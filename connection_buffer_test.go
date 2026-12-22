package srt

import (
	"io"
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

func newBufferTestConn(t *testing.T, config Config, options ...func(*srtConnConfig)) *bufferTestConn {
	b := &bufferTestConn{
		start:    time.Now(),
		shutdown: make(chan struct{}),
	}

	b.addr, _ = net.ResolveUDPAddr("udp", "127.0.0.1:6000")

	connConfig := srtConnConfig{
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
	}

	for _, option := range options {
		option(&connConfig)
	}

	b.c = newSRTConn(connConfig)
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

func TestConnectionBufferFullIsCountedAndLogged(t *testing.T) {
	config := DefaultConfig()
	config.ReceiverBufferSize = 32 * (config.MSS - UDP_HEADER_SIZE) // 32 packets
	require.NoError(t, config.Validate())

	clock := newFakeClock()
	logger := NewLogger([]string{"data:recv:bufferfull"})

	b := newBufferTestConn(t, config, func(c *srtConnConfig) {
		c.start = clock.Now()
		c.now = clock.Now
		c.logger = logger
	})

	logs := func() []string {
		messages := []string{}
		for {
			select {
			case l := <-logger.Listen():
				messages = append(messages, l.Message)
			default:
				return messages
			}
		}
	}

	b.push(0)
	b.push(31) // doesn't fit into a buffer of 32 packets
	b.push(32) // neither

	s := &Statistics{}
	b.c.Stats(s)
	require.Equal(t, uint64(2), s.Accumulated.PktRecvBufferFull)
	require.Equal(t, uint64(2), s.Accumulated.PktRecvDrop)
	require.Equal(t, uint64(1), s.Instantaneous.PktRecvBuf)

	// The first drop is logged right away, the next one not before the interval passed
	require.Equal(t, []string{
		"receive buffer full (32 packets), dropped packet 31. Increase ReceiverBufferSize, and FC, which caps it",
	}, logs())

	clock.Advance(bufferFullLogInterval - time.Second)
	b.push(33)
	require.Empty(t, logs())

	clock.Advance(time.Second)
	b.push(34)
	require.Equal(t, []string{
		"receive buffer full (32 packets), dropped 3 packets in the last 10s, the last one 34. Increase ReceiverBufferSize, and FC, which caps it",
	}, logs())

	b.requireOpen(t)
}

func TestConnectionReceiveBufferStats(t *testing.T) {
	config := DefaultConfig()
	config.ReceiverBufferSize = 32 * (config.MSS - UDP_HEADER_SIZE) // 32 packets
	require.NoError(t, config.Validate())

	b := newBufferTestConn(t, config)

	stats := func() StatisticsInstantaneous {
		s := &Statistics{}
		b.c.Stats(s)
		return s.Instantaneous
	}

	// One slot always stays free. As in libsrt, the available space is expressed in packets of the MSS.
	require.Equal(t, uint64(31), stats().PktRecvBufSize)
	require.Equal(t, uint64(31*config.MSS), stats().ByteAvailRecvBuf)

	// The packet isn't delivered during the test. Once it's acknowledged, it isn't available anymore.
	b.push(0)
	require.Eventually(t, func() bool {
		return stats().ByteAvailRecvBuf == uint64(30*config.MSS)
	}, time.Second, 10*time.Millisecond)
	require.Equal(t, uint64(31), stats().PktRecvBufSize)
	require.Equal(t, uint64(1), stats().PktRecvBuf)
}

func TestConnectionWriteAfterClose(t *testing.T) {
	b := newBufferTestConn(t, DefaultConfig())

	n, err := b.c.Write([]byte("payload"))
	require.NoError(t, err)
	require.Equal(t, 7, n)

	b.c.Close()

	// A closed connection doesn't take any data anymore, every time
	for range 100 {
		n, err := b.c.Write([]byte("payload"))
		require.Equal(t, io.EOF, err)
		require.Equal(t, 0, n)
	}
}
