package srt

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/congestion"
	"github.com/datarhei/gosrt/packet"
	"github.com/datarhei/gosrt/rand"
)

// maxGroupLinks limits the links of a group. libsrt has no limit, but its application can refuse every link in the
// listener callback. Here, the application only sees the first one.
const maxGroupLinks = 8

// groupKey identifies a group on a listener. The ID is chosen by the caller. libsrt only looks for the ID, but here
// the application accepts a group by the StreamID of its first link, so the others need the same one.
type groupKey struct {
	id       uint32
	streamId string
}

// group bonds connections to the same peer, its links. The application gets an ordinary connection without a
// network of its own. The links push the packets they receive into its receiver, so what one link loses, another
// one fills in. In libsrt, every link has its own receive buffer, and CUDTGroup::recv takes the next packet from the
// link that has it. The group is also the sender of the connection. It passes what the application writes to all
// links, even in a main/backup group, where libsrt would only use the active ones.
type group struct {
	congestion.Sender // Never gets a packet, so the statistics of the connection don't count sent packets

	key   groupKey
	start time.Time // The links share the clock for their timestamps
	conn  *srtConn  // The connection of the application, created with the first link and closed with the last one

	// Locks are taken in this order: ackLock of a link, recvLock, the lock of the receiver, lock
	recvLock sync.Mutex // For the TSBPD time base of conn
	lock     sync.Mutex // For the fields below, and limit and behind of the links
	links    []*groupLink
	next     circular.Number // The next packet to send
}

// add creates the connection for a new link, or a single connection if the group is nil. It returns nil if the
// group can't take the link.
func (g *group) add(config srtConnConfig) *srtConn {
	if g == nil {
		return newSRTConn(config)
	}

	g.lock.Lock()
	defer g.lock.Unlock()

	if g.conn != nil && (len(g.links) == 0 || len(g.links) == maxGroupLinks || config.config.PayloadSize < g.conn.config.PayloadSize) {
		return nil
	}

	config.start = g.start

	if g.conn == nil {
		connConfig := config
		connConfig.group = g
		connConfig.crypto = nil
		connConfig.onSend = func(packet.Packet) { g.close() } // It only sends a SHUTDOWN, when it's closed
		// Its packets have to fit into a later link over IPv6, too
		connConfig.config.PayloadSize = min(config.config.PayloadSize, maxPayloadSize(config.config.MSS, &net.UDPAddr{IP: net.IPv6zero}))
		g.conn = newSRTConn(connConfig)
		g.conn.peerIdleTimeout.Stop()
	}

	link := &groupLink{Receiver: g.conn.recv, group: g, limit: config.initialPacketSequenceNumber, first: config.initialPacketSequenceNumber}
	config.link = link
	config.initialPacketSequenceNumber = g.next
	link.conn = newSRTConn(config)
	g.links = append(g.links, link)

	return link.conn
}

// remove removes a closed link. The group is closed with its last link.
func (g *group) remove(link *groupLink) {
	g.lock.Lock()
	g.links = slices.DeleteFunc(g.links, func(l *groupLink) bool { return l == link })
	last := len(g.links) == 0
	g.lock.Unlock()

	if last {
		g.conn.close(link.conn.CloseReason())
	}
}

func (g *group) close() {
	g.lock.Lock()
	links := g.links
	g.links = nil
	g.lock.Unlock()

	for _, link := range links {
		link.conn.close(ErrClosed)
	}
}

func (g *group) snapshot() []*groupLink {
	g.lock.Lock()
	defer g.lock.Unlock()

	return slices.Clone(g.links)
}

// sendACK acknowledges the packets before seq on every link, but only as far as the link sent them itself. libsrt
// closes a connection that gets an ACK for a packet it didn't send yet, e.g. the idle link of a main/backup group.
func (g *group) sendACK(seq circular.Number, lite bool) {
	for _, link := range g.snapshot() {
		g.lock.Lock()
		// Once behind, a link stays behind until its next packet. Its limit may be too old to compare with.
		link.behind = link.behind || seq.Gt(link.limit)
		link.joined = link.joined || seq.Gte(link.first)
		ack := seq
		if link.behind {
			ack = link.limit
		}
		g.lock.Unlock()

		link.conn.sendACK(ack, lite)
	}
}

// sendNAK requests the missing packets from every link that already sent later ones. As with sendACK, libsrt closes
// a connection that gets a NAK for a packet it didn't send yet.
func (g *group) sendNAK(list []circular.Number) {
	for _, link := range g.snapshot() {
		g.lock.Lock()
		behind, last := link.behind, link.limit.Dec()
		g.lock.Unlock()

		sent := []circular.Number{}
		for i := 0; i < len(list) && !behind && list[i].Lte(last); i += 2 {
			sent = append(sent, list[i], list[i+1])
			if list[i+1].Gt(last) {
				sent[i+1] = last
			}
		}

		if len(sent) != 0 {
			link.conn.sendNAK(sent)
		}
	}
}

// Push sends a packet on all links. The links have their own senders, which number the packets the same way.
func (g *group) Push(p packet.Packet) {
	g.lock.Lock()
	defer g.lock.Unlock()

	g.links = slices.DeleteFunc(g.links, func(link *groupLink) bool {
		select {
		case link.conn.writeQueue <- p.Clone():
			return false
		default:
			// The link is stalled. It can't skip a packet, its sender would give the number to the next one. libsrt
			// also gives up a blocked link, if another one could send (CUDTGroup::sendBroadcast).
			go link.conn.close(ErrClosed)
			return true
		}
	})

	g.next = g.next.Inc()
	p.Decommission()
}

// groupLink is a link of a group, and the receiver of its connection. It passes the packets on to the receiver of
// the group. It doesn't implement the optional interfaces for dropping packets, another link may still have them.
type groupLink struct {
	congestion.Receiver // The receiver of the group

	group  *group
	conn   *srtConn
	first  circular.Number // The first packet that arrived on this link
	joined bool            // The group doesn't need any packet before the first one anymore
	limit  circular.Number // The packet after the last one that arrived on this link
	behind bool            // The group is past the limit
}

func (l *groupLink) Push(p packet.Packet) {
	l.group.lock.Lock()
	if l.limit.Equals(l.first) { // The packets since the handshake have only been sent on the other links
		l.first, l.joined = p.Header().PacketSequenceNumber, false
	}
	if next := p.Header().PacketSequenceNumber.Inc(); l.behind || next.Gt(l.limit) {
		l.limit, l.behind = next, false
	}
	l.group.lock.Unlock()

	p.Header().KeyBaseEncryptionFlag = packet.UnencryptedPacket // The link has decrypted it

	l.group.recvLock.Lock()
	defer l.group.recvLock.Unlock()

	l.group.conn.handleDataPacket(p)
}

// lossRTT returns the lowest RTT of the links that can send seq again, or 0 if there's none. The first of them to answer
// fills the gap.
func (g *group) lossRTT(seq circular.Number) uint64 {
	g.lock.Lock()
	defer g.lock.Unlock()

	var lowest uint64
	for _, link := range g.links {
		if link.behind || seq.Gte(link.limit) || !link.joined && seq.Lt(link.first) {
			continue
		}
		if rtt := uint64(link.conn.rtt.RTT()); lowest == 0 || rtt < lowest {
			lowest = rtt
		}
	}

	return lowest
}

func (l *groupLink) AvailableBuffer() uint32 { return l.group.conn.availableBuffer() }
func (l *groupLink) Tick(uint64)             {}                       // The connection of the group does it
func (l *groupLink) Flush()                  { go l.group.remove(l) } // Called when the link is closed

// GroupLink is a link for DialGroup.
type GroupLink struct {
	Address   string   // Address of the peer, "host:port"
	LocalAddr net.Addr // Optional *net.UDPAddr to send from, in order to select the network interface
}

// DialGroup connects to a peer that supports connection bonding over several links, and sends everything on all of
// them (broadcast). It returns as soon as the first link is connected. Links that fail or get lost are dialed again
// after a second, until the connection is closed, which happens if there's no link left.
func DialGroup(ctx context.Context, network string, links []GroupLink, config Config) (Conn, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context must not be nil")
	}

	random, err := rand.Int63()
	if err != nil {
		return nil, err
	}

	config.GroupConnect = true
	g := &group{
		// libsrt marks a group ID with bit 30 (SRTGROUP_MASK)
		key:   groupKey{id: uint32(random)&(1<<30-1) | 1<<30, streamId: config.StreamId},
		start: time.Now(),
		next:  circular.New(uint32(random>>32)&packet.MAX_SEQUENCENUMBER, packet.MAX_SEQUENCENUMBER),
	}

	ctx, cancel := context.WithCancel(ctx)
	results := make(chan error, len(links))
	connected := false
	returned := make(chan struct{})
	defer close(returned)

	for i, link := range links {
		go func() {
			// The listener ignores further links until the first one is accepted
			select {
			case <-time.After(time.Duration(i) * 100 * time.Millisecond):
			case <-ctx.Done():
			}

			conn, err := dial(ctx, network, link, config, g)
			results <- err
			<-returned

			for connected && g.conn.ctx.Err() == nil {
				if err == nil {
					<-conn.(*dialer).conn.ctx.Done()
				}

				time.Sleep(time.Second)
				conn, err = dial(g.conn.ctx, network, link, config, g)
			}
		}()
	}

	err = fmt.Errorf("no links")
	for range links {
		if err = <-results; err == nil {
			connected = true
			context.AfterFunc(g.conn.ctx, cancel) // For the links that are still being dialed
			return g.conn, nil
		}
	}

	cancel()
	g.close()
	return nil, err
}
