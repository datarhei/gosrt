package srt

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
)

// memLink connects two connections in memory, like a network without delay. Each packet is marshalled and
// parsed again, as on the wire.
type memLink struct {
	client atomic.Pointer[srtConn]
	server atomic.Pointer[srtConn]
	cut    atomic.Bool
	drop   atomic.Pointer[func(p packet.Packet) bool]
}

// Cut drops all packets in both directions from now on, as if the peers can't reach each other anymore.
func (l *memLink) Cut() {
	l.cut.Store(true)
}

// Drop drops the packets for which drop returns true, from now on. It's called with the packets of both directions,
// by the goroutines that send them.
func (l *memLink) Drop(drop func(p packet.Packet) bool) {
	l.drop.Store(&drop)
}

// sendTo returns an onSend function that delivers the packets, coming from addr, to the connection that to returns.
func (l *memLink) sendTo(to func() *srtConn, addr net.Addr) func(p packet.Packet) {
	return func(p packet.Packet) {
		drop := l.drop.Load()
		dropped := drop != nil && (*drop)(p)

		var data bytes.Buffer
		err := p.Marshal(&data)

		// Control packets are not sent again, as in listener.send and dialer.send
		if p.Header().IsControlPacket {
			p.Decommission()
		}

		if err != nil || dropped || l.cut.Load() {
			return
		}

		// The peer doesn't exist yet while the first connection is created
		peer := to()
		if peer == nil {
			return
		}

		q, err := packet.NewPacketFromData(addr, data.Bytes())
		if err != nil {
			return
		}

		peer.push(q)
	}
}

func memAddr(id uint32) net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6000 + int(id)}
}

// memConnConfig returns the config for a connection on a memLink, as it is after a handshake.
func memConnConfig(cfg Config, id, peer uint32, recvLatency, sendLatency uint64, peerFlowWindow uint32, isn circular.Number, onSend func(packet.Packet)) srtConnConfig {
	logger := cfg.Logger
	if logger == nil {
		logger = NewLogger(nil)
	}

	return srtConnConfig{
		version:                     5,
		localAddr:                   memAddr(id),
		remoteAddr:                  memAddr(peer),
		config:                      cfg,
		start:                       time.Now(),
		socketId:                    id,
		peerSocketId:                peer,
		tsbpdDelay:                  recvLatency,
		peerTsbpdDelay:              sendLatency,
		peerFlowWindow:              peerFlowWindow,
		initialPacketSequenceNumber: isn,
		onSend:                      onSend,
		logger:                      logger,
	}
}

// newMemPair returns two connections with the same config that are connected by a memLink, see newMemPairWith.
func newMemPair(t *testing.T, cfg Config) (*srtConn, *srtConn, *memLink) {
	t.Helper()

	return newMemPairWith(t, cfg, cfg)
}

// newMemPairWith returns two connections that are connected by a memLink, as they are after a handshake: version 5,
// the same initial sequence number, in each direction the larger of the sender's peer latency and the receiver's
// latency, and each with the flow window the other announces. It must be called in a synctest bubble, such that
// the connections' timers and tickers run on the bubble's clock. Both connections are closed when the test ends.
func newMemPairWith(t *testing.T, clientCfg, serverCfg Config) (*srtConn, *srtConn, *memLink) {
	t.Helper()

	if err := clientCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := serverCfg.Validate(); err != nil {
		t.Fatal(err)
	}

	link := &memLink{}

	isn := circular.New(1000, packet.MAX_SEQUENCENUMBER)

	// The latency of each direction, as negotiated in the handshake
	toServer := uint64(max(clientCfg.PeerLatency, serverCfg.ReceiverLatency).Microseconds())
	toClient := uint64(max(serverCfg.PeerLatency, clientCfg.ReceiverLatency).Microseconds())

	client := newSRTConn(memConnConfig(clientCfg, 1, 2, toClient, toServer, serverCfg.flightCapacity(), isn, link.sendTo(link.server.Load, memAddr(1))))
	link.client.Store(client)

	server := newSRTConn(memConnConfig(serverCfg, 2, 1, toServer, toClient, clientCfg.flightCapacity(), isn, link.sendTo(link.client.Load, memAddr(2))))
	link.server.Store(server)

	t.Cleanup(func() {
		client.Close()
		server.Close()
	})

	return client, server, link
}
