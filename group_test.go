package srt

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var groupISN = circular.New(1000, packet.MAX_SEQUENCENUMBER)

// groupPair is a caller and a listener group that are connected by memLinks. The payload of the packets that write
// sends is their index, starting with 0.
type groupPair struct {
	caller, listener *group

	t       *testing.T
	sockets uint32
	written uint32
	read    chan uint32
	delay   atomic.Int64 // The clock of the caller is behind by that many microseconds
}

// newGroupPair must be called in a synctest bubble.
func newGroupPair(t *testing.T) *groupPair {
	return &groupPair{
		caller:   &group{start: time.Now(), next: groupISN},
		listener: &group{start: time.Now(), next: groupISN},
		t:        t,
		read:     make(chan uint32, 20000),
	}
}

func (g *groupPair) add(group *group, id, peer uint32, isn circular.Number, send func(packet.Packet)) *srtConn {
	cfg := DefaultConfig()
	config := memConnConfig(cfg, id, peer, 120_000, 120_000, cfg.flightCapacity(), isn, send)
	config.tsbpdTimeBase = uint64(id) * 1_000_000 // The time of the handshake, only the one of the first link counts

	if group == g.caller {
		config.now = func() time.Time { return time.Now().Add(-time.Duration(g.delay.Load()) * time.Microsecond) }
	}

	return group.add(config)
}

// connect adds a link to both groups. The handshake announced isn. drop is optional, see memLink.Drop. It's called by
// one goroutine at a time.
func (g *groupPair) connect(isn circular.Number, drop func(p packet.Packet) bool) {
	g.t.Helper()

	g.sockets += 2
	callerId, listenerId := g.sockets, g.sockets+1

	link := &memLink{}
	if drop != nil {
		var lock sync.Mutex
		link.Drop(func(p packet.Packet) bool {
			lock.Lock()
			defer lock.Unlock()
			return drop(p)
		})
	}
	link.server.Store(g.add(g.listener, listenerId, callerId, isn, link.sendTo(link.client.Load, nil)))
	link.client.Store(g.add(g.caller, callerId, listenerId, isn, link.sendTo(link.server.Load, nil)))

	if g.sockets > 2 {
		return
	}

	go func() {
		for {
			p, err := g.listener.conn.ReadPacket()
			if err != nil {
				assert.Error(g.t, g.listener.conn.CloseReason(), "ReadPacket returned %v on an open group", err)
				return
			}
			g.read <- binary.BigEndian.Uint32(p.Data())
		}
	}()

	g.t.Cleanup(func() {
		g.caller.conn.Close()
		g.listener.conn.Close()
	})
}

// write sends n packets, one per interval.
func (g *groupPair) write(n int, interval time.Duration) {
	g.t.Helper()

	for range n {
		_, err := g.caller.conn.Write(binary.BigEndian.AppendUint32(nil, g.written))
		require.NoError(g.t, err)
		g.written++
		time.Sleep(interval)
	}
}

// requireAll checks that every written packet has been read, once and in order.
func (g *groupPair) requireAll() {
	g.t.Helper()

	time.Sleep(200 * time.Millisecond)

	require.Len(g.t, g.read, int(g.written))
	for i := range g.written {
		require.Equal(g.t, i, <-g.read)
	}
}

// index returns the index of a data packet, taken from its sequence number, or -1 for a control packet.
func index(p packet.Packet) int {
	if p.Header().IsControlPacket {
		return -1
	}

	return int(groupISN.Distance(p.Header().PacketSequenceNumber))
}

// Every link never delivers a third of the packets, not even if they are sent again.
func TestGroupLinksComplementEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, func(p packet.Packet) bool { return index(p)%3 == 0 })
		g.connect(groupISN, func(p packet.Packet) bool { return index(p)%3 == 1 })

		g.write(300, time.Millisecond)
		require.InDelta(t, 180, len(g.read), 20, "the latency is 120 ms")
		g.requireAll()

		var received Statistics
		g.listener.conn.Stats(&received)

		require.Zero(t, received.Instantaneous.MsRTT)
		require.Equal(t, uint64(300), received.Accumulated.PktRecvUnique)
		require.Zero(t, received.Accumulated.PktRecvDrop, "a copy from the other link isn't a dropped packet")
	})
}

// The first packet and one in the middle are lost on both links.
func TestGroupRequestsWhatAllLinksLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lost := func(p packet.Packet) bool {
			return (index(p) == 0 || index(p) == 50) && !p.Header().RetransmittedPacketFlag
		}

		g := newGroupPair(t)
		g.connect(groupISN, lost)
		g.connect(groupISN, lost)

		g.write(100, time.Millisecond)
		g.requireAll()
	})
}

// libsrt closes a link that gets an ACK or a NAK for a packet it didn't send yet.
func TestGroupFeedbackStaysWithinLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var acks []uint32
		var naks, activeNAKs []circular.Number

		nakList := func(p packet.Packet) []circular.Number {
			cif := &packet.CIFNAK{}
			if p.Header().IsControlPacket && p.Header().ControlType == packet.CTRLTYPE_NAK {
				assert.NoError(t, p.UnmarshalCIF(cif))
			}
			return cif.LostPacketSequenceNumber
		}

		g := newGroupPair(t)
		g.connect(groupISN, func(p packet.Packet) bool {
			activeNAKs = append(activeNAKs, nakList(p)...)
			return index(p) == 20 && !p.Header().RetransmittedPacketFlag
		})
		g.connect(groupISN, func(p packet.Packet) bool {
			naks = append(naks, nakList(p)...)
			if p.Header().IsControlPacket && p.Header().ControlType == packet.CTRLTYPE_ACK {
				cif := &packet.CIFACK{}
				assert.NoError(t, p.UnmarshalCIF(cif))
				acks = append(acks, cif.LastACKPacketSequenceNumber.Val())
			}
			return index(p) >= 0
		})
		link := g.listener.links[1]

		g.write(100, time.Millisecond)
		g.requireAll()
		require.NotEmpty(t, activeNAKs)

		// After half of the sequence space, the group looks as if it were before the limit of the link
		far := groupISN.Add(1<<30 + 1000)
		g.listener.sendACK(far, false)
		g.listener.sendNAK([]circular.Number{far, far})
		synctest.Wait()

		require.Empty(t, naks)
		require.NotEmpty(t, acks)
		for _, ack := range acks {
			require.Equal(t, groupISN.Val(), ack)
		}

		// The first packet after that takes the link along, older ones don't take it back
		push := func(seq circular.Number) {
			p := packet.NewPacket(nil)
			p.Header().PacketSequenceNumber = seq
			link.Push(p)
		}
		push(far)
		require.Equal(t, far.Inc(), link.limit)

		// A gap is only requested up to the last packet of the link
		link.limit = groupISN.Add(6)
		push(groupISN.Add(1))
		g.listener.sendNAK([]circular.Number{groupISN.Add(2), groupISN.Add(9), groupISN.Add(12), groupISN.Add(12)})
		synctest.Wait()
		require.Equal(t, []circular.Number{groupISN.Add(2), groupISN.Add(5)}, naks)
	})
}

// The second link starts to deliver further ahead than the receive buffer reaches, just before the first one is lost.
func TestGroupSwitchesToBackupLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const start = DEFAULT_RCVBUF_PACKETS + 1000

		g := newGroupPair(t)
		g.connect(groupISN, nil)
		g.connect(groupISN, func(p packet.Packet) bool { return index(p) >= 0 && index(p) < start })

		g.write(start+20, time.Millisecond)
		g.listener.links[0].conn.Close()
		g.write(200, time.Millisecond)
		g.requireAll()
	})
}

func TestGroupDropsStalledLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, nil)
		g.connect(groupISN, nil)

		// The connection waits for packets on the old queue
		synctest.Wait()
		g.caller.links[0].conn.writeQueue = make(chan packet.Packet)

		p := packet.NewPacket(nil)
		p.SetData(binary.BigEndian.AppendUint32(nil, g.written))
		g.written++

		g.caller.conn.snd.Push(p)
		require.Len(t, g.caller.snapshot(), 1, "the link must not get a later packet")

		synctest.Wait()
		require.Len(t, g.listener.snapshot(), 1, "the link has to be closed")

		g.write(20, time.Millisecond)
		g.requireAll()
	})
}

// The handshake of the second link takes the time of 5 packets.
func TestGroupLateLinkNumbersPacketsAsGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, nil)
		g.write(10, 100*time.Millisecond)

		synctest.Wait()
		isn := g.caller.next
		g.write(5, time.Millisecond)

		packets := 0
		g.connect(isn, func(p packet.Packet) bool {
			if index(p) >= 0 {
				packets++
				assert.Equal(t, binary.BigEndian.Uint32(p.Data()), uint32(index(p)))
			}
			return false
		})
		g.write(10, time.Millisecond)
		g.requireAll()
		require.Equal(t, 10, packets)
	})
}

func TestGroupClosesWithLastLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, nil)
		g.connect(groupISN, nil)

		g.caller.links[0].conn.Close()
		synctest.Wait()
		require.Len(t, g.listener.snapshot(), 1)
		require.NoError(t, g.listener.conn.CloseReason())

		// Closing the connection closes the links before it returns, such that the peer gets the SHUTDOWN
		last := g.caller.links[0].conn
		g.caller.conn.Close()
		require.ErrorIs(t, last.CloseReason(), ErrClosed)
		require.Nil(t, g.add(g.caller, 98, 99, groupISN, nil))

		synctest.Wait()
		require.ErrorIs(t, g.listener.conn.CloseReason(), ErrPeerShutdown)
	})
}

// The first link uses IPv4. IPv6 leaves less room for the payload.
func TestGroupTakesIPv6Link(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, nil)

		config := DefaultConfig()
		config.PayloadSize = maxPayloadSize(config.MSS, &net.UDPAddr{IP: net.IPv6loopback})
		require.NotNil(t, g.caller.add(memConnConfig(config, 98, 99, 120_000, 120_000, config.flightCapacity(), groupISN, func(packet.Packet) {})))
	})
}

// A gap within the reorder tolerance is reported when there's just enough time left for a link to send it again.
func TestGroupLossRTT(t *testing.T) {
	for name, tc := range map[string]struct {
		fast   []uint32 // The packets that arrive on the fast link
		change func(fast *groupLink)
		want   time.Duration // Before the packet is due
	}{
		"both links":           {[]uint32{0, 1, 2, 3, 4, 6}, func(*groupLink) {}, 10 * time.Millisecond},
		"fast link is cut":     {[]uint32{0, 1, 2, 3, 4}, func(*groupLink) {}, 100 * time.Millisecond},
		"fast link is new":     {[]uint32{6}, func(*groupLink) {}, 100 * time.Millisecond},
		"fast link has joined": {[]uint32{6}, func(fast *groupLink) { fast.joined = true }, 10 * time.Millisecond},
		"fast link is behind":  {[]uint32{0, 1, 2, 3, 4, 6}, func(fast *groupLink) { fast.behind = true }, 100 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.LossMaxTTL = 50
				g, start := &group{start: time.Now(), next: groupISN}, time.Now()
				reported := make(chan time.Duration, 100)

				for id, rtt := range []float64{10_000, 100_000} {
					link := g.add(memConnConfig(cfg, uint32(id), 9, 400_000, 400_000, cfg.flightCapacity(), groupISN, func(p packet.Packet) {
						if p.Header().ControlType == packet.CTRLTYPE_NAK {
							reported <- time.Since(start)
						}
					}))
					link.rtt.lock.Lock()
					link.rtt.rtt = rtt
					link.rtt.lock.Unlock()

					packets := []uint32{0, 1, 2, 3, 4, 6}
					if id == 0 {
						packets = tc.fast
					}
					for _, n := range packets {
						p := dataPacket(nil, uint32(id), groupISN.Add(n).Val())
						p.Header().Timestamp = 1
						link.push(p)
					}
				}
				defer g.conn.Close()

				synctest.Wait()
				g.lock.Lock()
				tc.change(g.links[0])
				g.lock.Unlock()

				require.InDelta(t, 400*time.Millisecond-tc.want-20*time.Millisecond, <-reported, float64(11*time.Millisecond))
			})
		})
	}
}

func TestGroupFollowsDrift(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGroupPair(t)
		g.connect(groupISN, nil)
		g.connect(groupISN, nil)
		g.write(1, 10*time.Millisecond)

		// The first packet, which the drift is relative to, waited up to 10 ms for the tick of the sender
		g.delay.Store(30_000)
		g.write(2000, 7*time.Millisecond)
		synctest.Wait()

		drift := g.listener.conn.tsbpdDrift
		require.InDelta(t, 25_000, drift, 6000)

		// The delay of a link doesn't make the drift jump
		g.listener.links[1].conn.addDriftSample(g.caller.conn.getTimestampForPacket()-500_000, time.Second)
		require.InDelta(t, drift, g.listener.conn.tsbpdDrift, 50)
	})
}
