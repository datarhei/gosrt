package srt

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// The connection passes the RTT from the ACKACKs on to the receiver, which reports a gap within the reorder
// tolerance early enough for a retransmission to arrive in time: with a larger RTT, earlier.
func TestConnectionPassesRTTToReceiver(t *testing.T) {
	const tsbpdDelay = 2 * time.Second

	start := time.Now()
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:6000")

	config := DefaultConfig()
	config.LossMaxTTL = 50
	config.LossMinTTL = 50

	var nakSent atomic.Int64 // time.Since(start) in microseconds, 0 = none
	c := newSRTConn(srtConnConfig{
		version:                     5,
		isCaller:                    true,
		localAddr:                   addr,
		remoteAddr:                  addr,
		config:                      config,
		start:                       start,
		socketId:                    1,
		peerSocketId:                2,
		tsbpdDelay:                  uint64(tsbpdDelay.Microseconds()),
		peerTsbpdDelay:              uint64(tsbpdDelay.Microseconds()),
		initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		onSend: func(p packet.Packet) {
			if p.Header().IsControlPacket && p.Header().ControlType == packet.CTRLTYPE_NAK {
				nakSent.CompareAndSwap(0, time.Since(start).Microseconds())
			}
		},
		logger: NewLogger(nil),
	})
	t.Cleanup(func() { c.Close() })

	// ACKACKs for ACKs that were sent 1 s ago: the smoothed RTT converges to 1 s.
	for i := range uint32(40) {
		number := uint32(1<<30) + i
		c.ackLock.Lock()
		c.ackNumbers[number] = ackRecord{timestamp: time.Now().Add(-time.Second)}
		c.ackLock.Unlock()

		p := packet.NewPacket(addr)
		p.Header().IsControlPacket = true
		p.Header().ControlType = packet.CTRLTYPE_ACKACK
		p.Header().TypeSpecific = number
		c.handlePacket(p)
	}
	require.InDelta(t, float64(time.Second.Microseconds()), c.rtt.RTT(), 20_000)

	// Packet 1 is lost; packet 0 is due 2 s after it was sent.
	sent := time.Since(start)
	for _, seq := range []uint32{0, 2} {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
		p.Header().MessageNumber = 1
		p.Header().Timestamp = uint32(sent.Microseconds())
		p.SetData([]byte("payload"))
		c.handlePacket(p)
	}

	// With the RTT of 1 s, the gap is reported about 1 s before packet 0 is due, i.e. about 1 s after it was
	// sent. With the receiver's initial RTT of 100 ms, it would be reported only after 1.88 s.
	require.Eventually(t, func() bool { return nakSent.Load() != 0 }, 1500*time.Millisecond, 5*time.Millisecond)
	after := time.Duration(nakSent.Load())*time.Microsecond - sent
	require.Greater(t, after, 700*time.Millisecond, "not before the gap is close to its deadline")
	require.Less(t, after, 1500*time.Millisecond)
}

// The connection passes LossMaxDelay on to the receiver: a gap within the reorder tolerance is reported once
// it's that old, long before its deadline.
func TestConnectionPassesLossMaxDelayToReceiver(t *testing.T) {
	const tsbpdDelay = 2 * time.Second

	start := time.Now()
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:6000")

	config := DefaultConfig()
	config.LossMaxTTL = 50
	config.LossMinTTL = 50
	config.LossMaxDelay = 200 * time.Millisecond

	var nakSent atomic.Int64 // time.Since(start) in microseconds, 0 = none
	c := newSRTConn(srtConnConfig{
		version:                     5,
		isCaller:                    true,
		localAddr:                   addr,
		remoteAddr:                  addr,
		config:                      config,
		start:                       start,
		socketId:                    1,
		peerSocketId:                2,
		tsbpdDelay:                  uint64(tsbpdDelay.Microseconds()),
		peerTsbpdDelay:              uint64(tsbpdDelay.Microseconds()),
		initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		onSend: func(p packet.Packet) {
			if p.Header().IsControlPacket && p.Header().ControlType == packet.CTRLTYPE_NAK {
				nakSent.CompareAndSwap(0, time.Since(start).Microseconds())
			}
		},
		logger: NewLogger(nil),
	})
	t.Cleanup(func() { c.Close() })

	// Packet 1 is lost; packet 0 is due 2 s after it was sent.
	sent := time.Since(start)
	for _, seq := range []uint32{0, 2} {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
		p.Header().MessageNumber = 1
		p.Header().Timestamp = uint32(sent.Microseconds())
		p.SetData([]byte("payload"))
		c.handlePacket(p)
	}

	// Reported after about 200 ms. Without LossMaxDelay, only the deadline check would report it, about
	// 1.88 s after it was sent (the receiver's initial RTT is 100 ms).
	require.Eventually(t, func() bool { return nakSent.Load() != 0 }, time.Second, 5*time.Millisecond)
	after := time.Duration(nakSent.Load())*time.Microsecond - sent
	require.Greater(t, after, 150*time.Millisecond, "not before the gap is 200 ms old")
	require.Less(t, after, 500*time.Millisecond)
}
