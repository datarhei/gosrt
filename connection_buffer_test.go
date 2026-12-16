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

type bufferTestConn struct {
	c            *srtConn
	addr         net.Addr
	start        time.Time
	shutdown     chan struct{} // closed by onShutdown
	shutdownSent atomic.Bool   // a SHUTDOWN packet has been sent to the peer
}

func newBufferTestConn(t *testing.T, config Config) *bufferTestConn {
	b := &bufferTestConn{
		start:    time.Now(),
		shutdown: make(chan struct{}),
	}

	b.addr, _ = net.ResolveUDPAddr("udp", "127.0.0.1:6000")

	b.c = newSRTConn(srtConnConfig{
		version:                     5,
		isCaller:                    true,
		localAddr:                   b.addr,
		remoteAddr:                  b.addr,
		config:                      config,
		start:                       b.start,
		socketId:                    1,
		peerSocketId:                2,
		tsbpdTimeBase:               uint64(time.Since(b.start).Microseconds()),
		tsbpdDelay:                  uint64(time.Hour.Microseconds()), // no packet is delivered during the test
		peerTsbpdDelay:              uint64((120 * time.Millisecond).Microseconds()),
		initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		onSend: func(p packet.Packet) {
			if p.Header().IsControlPacket && p.Header().ControlType == packet.CTRLTYPE_SHUTDOWN {
				b.shutdownSent.Store(true)
			}
		},
		onShutdown: func(*srtConn) { close(b.shutdown) },
		logger:     NewLogger(nil),
	})
	t.Cleanup(func() { b.c.Close() })

	return b
}

func (b *bufferTestConn) push(seq uint32) {
	p := packet.NewPacket(b.addr)
	p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
	p.Header().MessageNumber = 1
	p.Header().Timestamp = uint32(time.Since(b.start).Microseconds())
	p.SetData([]byte("payload"))

	b.c.handlePacket(p)
}

func (b *bufferTestConn) pktRecvBuf() uint64 {
	s := &Statistics{}
	b.c.Stats(s)

	return s.Instantaneous.PktRecvBuf
}

func (b *bufferTestConn) requireOpen(t *testing.T) {
	select {
	case <-b.shutdown:
		require.Fail(t, "connection has been closed")
	case <-time.After(100 * time.Millisecond):
	}
	require.False(t, b.shutdownSent.Load())
}

func TestConnectionReceiveBufferSize(t *testing.T) {
	config := DefaultConfig()
	config.ReceiverBufferSize = 32 * (config.MSS - UDP_HEADER_SIZE) // 32 packets
	require.NoError(t, config.Validate())

	b := newBufferTestConn(t, config)

	b.push(0)
	b.push(30) // the last one that fits into a buffer of 32 packets
	b.push(31) // fits into the default buffer, but not into this one
	require.Equal(t, uint64(2), b.pktRecvBuf())

	b.requireOpen(t)
}

func TestConnectionSequenceDiscrepancyCloses(t *testing.T) {
	b := newBufferTestConn(t, DefaultConfig())

	// Doesn't fit into the default buffer of 8192 packets, which is empty
	b.push(DEFAULT_RCVBUF_PACKETS - 1)

	select {
	case <-b.shutdown:
	case <-time.After(2 * time.Second):
		require.Fail(t, "connection hasn't been closed")
	}
	require.True(t, b.shutdownSent.Load())
	require.Equal(t, uint64(0), b.pktRecvBuf())
}

func TestConnectionBufferFullDoesNotClose(t *testing.T) {
	b := newBufferTestConn(t, DefaultConfig())

	b.push(0)
	b.push(DEFAULT_RCVBUF_PACKETS - 1) // doesn't fit, but the buffer isn't empty
	require.Equal(t, uint64(1), b.pktRecvBuf())

	b.requireOpen(t)
}
