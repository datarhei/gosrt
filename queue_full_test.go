package srt

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func TestQueueFullLog(t *testing.T) {
	l := queueFullLog{}
	start := time.Now()

	// The first drop is logged right away
	require.Equal(t, "queue is full (10 packets), dropped a packet. The application doesn't keep up with receiving", l.drop(start, "queue is full (10 packets)"))

	// Later ones at most every queueFullLogInterval, with the number of packets since the last message
	require.Empty(t, l.drop(start.Add(time.Second), "queue is full (10 packets)"))
	require.Empty(t, l.drop(start.Add(9*time.Second), "queue is full (10 packets)"))
	require.Equal(t, "queue is full (10 packets), dropped 3 packets in the last 10s. The application doesn't keep up with receiving", l.drop(start.Add(10*time.Second), "queue is full (10 packets)"))
	require.Empty(t, l.drop(start.Add(11*time.Second), "queue is full (10 packets)"))
}

// collectLogs returns the messages that have been logged so far. They are queued synchronously.
func collectLogs(logger Logger) []string {
	messages := []string{}
	for len(logger.Listen()) != 0 {
		l := <-logger.Listen()
		messages = append(messages, l.Topic+": "+l.Message)
	}

	return messages
}

func dataPacket(addr net.Addr, socketId uint32, seq uint32) packet.Packet {
	p := packet.NewPacket(addr)
	p.Header().IsControlPacket = false
	p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
	p.Header().PacketPositionFlag = packet.SinglePacket
	p.Header().DestinationSocketId = socketId
	p.SetData([]byte("hello"))

	return p
}

func TestConnNetworkQueueFull(t *testing.T) {
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"connection:error"})

	_, server, _ := newMemPair(t, config)

	// Holding the crypto lock stops the handling of data packets after the first one
	server.cryptoLock.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			server.cryptoLock.Unlock()
		}
	}()

	server.push(dataPacket(server.remoteAddr, server.socketId, 1000))

	deadline := time.Now().Add(2 * time.Second)
	for len(server.networkQueue) != 0 {
		require.True(t, time.Now().Before(deadline), "the first packet hasn't been taken from the queue")
		runtime.Gosched()
	}

	// The queue is filled, and five more packets are dropped
	for i := range cap(server.networkQueue) + 5 {
		server.push(dataPacket(server.remoteAddr, server.socketId, 1001+uint32(i)))
	}

	stats := Statistics{}
	server.Stats(&stats)
	require.Equal(t, uint64(5), stats.Accumulated.PktRecvQueueFull)
	require.Equal(t, uint64(5), stats.Interval.PktRecvQueueFull)

	// Only the first drop is logged
	messages := collectLogs(config.Logger)
	require.Equal(t, []string{"connection:error: network queue is full (1024 packets), dropped a packet. The application doesn't keep up with receiving"}, messages)

	server.cryptoLock.Unlock()
	unlocked = true
}

func TestListenReceiveQueueFull(t *testing.T) {
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"listen"})

	_, server, _ := newMemPair(t, DefaultConfig())

	ln := &listener{
		config:   config,
		conns:    map[uint32]*srtConn{server.socketId: server, 42: nil},
		rcvQueue: make(chan packet.Packet, 2048),
	}

	// A packet for a connection is counted on it
	ln.receiveQueueFull(dataPacket(server.remoteAddr, server.socketId, 1000))
	ln.receiveQueueFull(dataPacket(server.remoteAddr, server.socketId, 1001))

	// Packets for an unknown or a pending connection are only logged
	ln.receiveQueueFull(dataPacket(server.remoteAddr, 4711, 1002))
	ln.receiveQueueFull(dataPacket(server.remoteAddr, 42, 1003))

	require.Equal(t, uint64(2), server.pktRecvQueueFull.Load())

	messages := collectLogs(config.Logger)
	require.Equal(t, []string{"listen: receive queue is full (2048 packets), dropped a packet. The application doesn't keep up with receiving"}, messages)
}

func TestDialReceiveQueueFull(t *testing.T) {
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"dial"})

	_, server, _ := newMemPair(t, DefaultConfig())

	dl := &dialer{
		config:   config,
		rcvQueue: make(chan packet.Packet, 2048),
	}

	// Before the connection is established, the packet is only logged
	dl.receiveQueueFull(dataPacket(server.remoteAddr, server.socketId, 1000))
	require.Equal(t, uint64(0), server.pktRecvQueueFull.Load())

	dl.conn = server
	dl.receiveQueueFull(dataPacket(server.remoteAddr, server.socketId, 1001))
	require.Equal(t, uint64(1), server.pktRecvQueueFull.Load())

	messages := collectLogs(config.Logger)
	require.Len(t, messages, 1)
	require.True(t, strings.HasPrefix(messages[0], "dial: receive queue is full (2048 packets)"))
}
