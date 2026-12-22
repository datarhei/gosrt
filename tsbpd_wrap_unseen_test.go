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

// fakeClock is a clock for the timestamps of a connection (srtConnConfig.now) that only moves when it's advanced.
type fakeClock struct {
	base   time.Time
	offset atomic.Int64 // nanoseconds
}

func newFakeClock() *fakeClock {
	return &fakeClock{base: time.Now()}
}

func (f *fakeClock) Now() time.Time {
	return f.base.Add(time.Duration(f.offset.Load()))
}

func (f *fakeClock) Advance(d time.Duration) {
	f.offset.Add(int64(d))
}

// TestTSBPDWrapUnseen: the wrap of the peer's timestamp (32 bits of microseconds, every 71.6 minutes) is tracked with the
// data packets alone: a packet stamped in the last 30 s before the wrap starts the wrapping period, one stamped 30 to 60 s
// after it ends the period and carries the wrap. A peer that keeps its connection (keepalives) and sends no data packet in
// one of those two windows wraps unseen, and every data packet after it must still be delivered after the TSBPD delay from
// its arrival.
//
// Measured on a relay (MediaMTX v1.21.4, gosrt v0.13.0, 10 Dec 2026): a publisher silent from 32 s before its wrap to 5 s
// after it was kept by the relay, and from then on every packet it sent was received and none was handed on (the receive
// buffer held 30 s of them at the end of the run, growing a second each second).
//
// A packet timed 2^32 us early reads in one of two ways, by the peer's clock. A peer whose clock was near its wrap when
// the connection started (the measured sender) has a negative clock offset here, the packet's time falls below zero and
// reads, unsigned, as never due: held. A peer whose clock started with the connection (every sender up 71.6 minutes) has
// an offset near zero, and the packet reads as long due: delivered at once, with no latency buffer left to recover a
// lost packet in. Both silences are walked for both peers, on a clock that the test advances.
func TestTSBPDWrapUnseen(t *testing.T) {
	const tsRange = uint64(packet.MAX_TIMESTAMP) + 1

	for _, tc := range []struct {
		name      string
		upSince   bool          // the peer's clock started with the connection, 71.6 minutes less the lead ago
		lead      time.Duration // from the start to the wrap of the peer's timestamp
		dataUntil time.Duration // data packets from the start until then
		dataAgain time.Duration // and again from then on; nothing in between
	}{
		// The last packet before the silence is stamped 31.5 s before the wrap: the wrapping period never starts.
		{"no data packet in the 30 s before the wrap", false, 32 * time.Second, 500 * time.Millisecond, 34 * time.Second},
		{"no data packet in the 30 s before the wrap, a connection up 71 minutes", true, 32 * time.Second, 500 * time.Millisecond, 34 * time.Second},
		// Data through the wrap until 2 s after it, the next packet 62 s after it: the wrapping period never ends.
		{"no data packet 30 to 60 s after the wrap", false, 1 * time.Second, 3 * time.Second, 63 * time.Second},
		{"no data packet 30 to 60 s after the wrap, a connection up 71 minutes", true, 1 * time.Second, 3 * time.Second, 63 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			start := clock.Now()
			elapsed := func() time.Duration { return clock.Now().Sub(start) }
			p0 := tsRange - uint64(tc.lead.Microseconds())
			peerTS := func() uint32 { return uint32((p0 + uint64(elapsed().Microseconds())) % tsRange) }

			// The connection's own start: now, or as long ago as the peer's clock reads (the two clocks side by side).
			connStart := start
			if tc.upSince {
				connStart = start.Add(-time.Duration(p0) * time.Microsecond)
			}

			addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:6000")

			c := newSRTConn(srtConnConfig{
				version:                     5,
				isCaller:                    true,
				localAddr:                   addr,
				remoteAddr:                  addr,
				config:                      DefaultConfig(),
				start:                       connStart,
				now:                         clock.Now,
				socketId:                    1,
				peerSocketId:                2,
				tsbpdTimeBase:               0,
				tsbpdDelay:                  uint64((120 * time.Millisecond).Microseconds()),
				peerTsbpdDelay:              uint64((120 * time.Millisecond).Microseconds()),
				initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
				onSend:                      func(p packet.Packet) {},
				onShutdown:                  func(c *srtConn) {},
				logger:                      NewLogger(nil),
			})
			defer c.Close()

			seq := uint32(0)
			// send hands the connection a data packet stamped with the peer's time now; it returns the packet's delivery
			// time and the connection's time now, as the receiver compares them (unsigned).
			send := func() (uint64, uint64) {
				p := packet.NewPacket(addr)
				p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
				p.Header().MessageNumber = 1
				p.Header().Timestamp = peerTS()
				seq++

				c.handlePacket(p)

				return p.Header().PktTsbpdTime, c.tsbpdTimeBase + c.getTimestamp()
			}
			// margin sends a data packet and returns how long it will wait for its delivery.
			margin := func() time.Duration {
				due, now := send()

				return time.Duration(int64(due)-int64(now)) * time.Microsecond
			}

			for elapsed() < tc.dataUntil {
				require.Equal(t, 120*time.Millisecond, margin(), "data before the silence")
				clock.Advance(10 * time.Millisecond)
			}

			// The silence: the peer keeps the connection and sends no data packet.
			clock.Advance(tc.dataAgain - elapsed())

			due, now := send()
			first := time.Duration(int64(due)-int64(now)) * time.Microsecond
			reads := "due after its delay"
			if due <= now {
				reads = "long due: delivered at once, no latency buffer"
			} else if due-now > tsRange {
				reads = "never due: held"
			}
			t.Logf("the first data packet after the silence, stamped %d us after the wrap, is timed %v from its arrival (%s); wraps carried: %d",
				peerTS(), first.Round(time.Millisecond), reads, c.tsbpdTimeBaseOffset/tsRange)
			require.Equal(t, 120*time.Millisecond, first, "the first data packet after the silence")
			require.False(t, c.tsbpdWrapPeriod, "the wrapping period is over")
			require.Equal(t, tsRange, c.tsbpdTimeBaseOffset, "the wrap is carried once")

			for i := 0; i < 20; i++ {
				clock.Advance(10 * time.Millisecond)
				require.Equal(t, 120*time.Millisecond, margin(), "data after the silence")
			}
			require.Equal(t, tsRange, c.tsbpdTimeBaseOffset, "the wrap is carried once")
		})
	}
}

// TestTSBPDWrapUnseenByState: the cases that would take a walk through one or two whole ranges of the timestamp
// (71.6 minutes each), read from the state such a connection is in at its next data packet. The peer's clock
// started with the connection (offset 0), and the packet is stamped with the connection's own age.
func TestTSBPDWrapUnseenByState(t *testing.T) {
	const tsRange = uint64(packet.MAX_TIMESTAMP) + 1
	second := uint64(time.Second.Microseconds())

	for _, tc := range []struct {
		name       string
		age        uint64 // the connection's age at the packet, in us
		wrapPeriod bool   // the wrapping period is on (a data packet was stamped in the 30 s before a wrap)
		drift      int64  // the drift correction in force, in us
		lag        uint64 // how far the peer's clock has fallen behind the connection's, in us
		wantOffset uint64 // the time base offset after the packet
		wantPeriod bool   // the wrapping period after the packet
	}{
		// Silent through two wraps: both are carried.
		{"two wraps in one silence", 2*tsRange + 10*second, false, 0, 0, 2 * tsRange, false},
		// The period started before one wrap, the silence ran through that wrap and the next, and the packet is stamped
		// 10 s after the second: the period's own wrap and the unseen one are both carried.
		{"the wrapping period on, silent through its wrap and the next", 2*tsRange + 10*second, true, 0, 0, 2 * tsRange, false},
		// The control: a wrap the period saw. The packet is stamped 10 s after it and timed by the period; nothing is
		// carried here, and the period ends as before, with a packet stamped 30 to 60 s after the wrap.
		{"the control: a wrap the wrapping period saw", tsRange + 10*second, true, 0, 0, 0, true},
		// The control: a peer whose clock has fallen 40 minutes (more than half the range) behind over a long
		// connection, the drift correction holding it. Its packets are on time; no wrap is taken.
		{"the control: clocks 40 minutes apart, held by the drift correction", 50 * 60 * second, false, int64(40 * 60 * second), 40 * 60 * second, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:6000")
			clock := newFakeClock()
			start := clock.Now().Add(-time.Duration(tc.age) * time.Microsecond)

			c := newSRTConn(srtConnConfig{
				version:                     5,
				isCaller:                    true,
				localAddr:                   addr,
				remoteAddr:                  addr,
				config:                      DefaultConfig(),
				start:                       start,
				now:                         clock.Now,
				socketId:                    1,
				peerSocketId:                2,
				tsbpdTimeBase:               0,
				tsbpdDelay:                  uint64((120 * time.Millisecond).Microseconds()),
				peerTsbpdDelay:              uint64((120 * time.Millisecond).Microseconds()),
				initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
				onSend:                      func(p packet.Packet) {},
				onShutdown:                  func(c *srtConn) {},
				logger:                      NewLogger(nil),
			})
			defer c.Close()

			// The state the connection is in: its peer's offset known, the wraps it has carried (none).
			c.havePeerOffset = true
			c.tsbpdPeerOffset = 0
			c.tsbpdTimeBaseOffset = 0
			c.tsbpdWrapPeriod = tc.wrapPeriod
			c.tsbpdDrift = tc.drift

			p := packet.NewPacket(addr)
			p.Header().PacketSequenceNumber = circular.New(0, packet.MAX_SEQUENCENUMBER)
			p.Header().MessageNumber = 1
			p.Header().Timestamp = uint32((uint64(clock.Now().Sub(start).Microseconds()) - tc.lag) % tsRange)

			c.handlePacket(p)

			now := c.tsbpdTimeBase + c.getTimestamp()
			wait := time.Duration(int64(p.Header().PktTsbpdTime)-int64(now)) * time.Microsecond
			t.Logf("the packet is timed %v from its arrival; wraps carried: %d; the wrapping period on: %v",
				wait.Round(time.Millisecond), c.tsbpdTimeBaseOffset/tsRange, c.tsbpdWrapPeriod)
			require.Equal(t, 120*time.Millisecond, wait, "the packet's delivery")
			require.Equal(t, tc.wantOffset, c.tsbpdTimeBaseOffset, "the wraps carried")
			require.Equal(t, tc.wantPeriod, c.tsbpdWrapPeriod, "the wrapping period")
		})
	}
}
