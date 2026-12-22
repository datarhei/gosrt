package srt

import (
	"regexp"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/congestion"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// handshakeFlowWindows returns the flow windows of the handshakes that have been logged as sent.
func handshakeFlowWindows(logger Logger) []uint32 {
	re := regexp.MustCompile(`maxFlowWindowSize: 0x[0-9a-f]+ \((\d+)\)`)

	windows := []uint32{}
	for {
		select {
		case l := <-logger.Listen():
			if m := re.FindStringSubmatch(l.Message); m != nil {
				n, _ := strconv.ParseUint(m[1], 10, 32)
				windows = append(windows, uint32(n))
			}
		default:
			return windows
		}
	}
}

func TestHandshakeAnnouncesFlowWindow(t *testing.T) {
	// The listener has a receive buffer of 100 packets, the caller the default buffer, but a smaller FC
	listenConfig := DefaultConfig()
	listenConfig.ReceiverBufferSize = 100 * (listenConfig.MSS - UDP_HEADER_SIZE)
	listenConfig.Logger = NewLogger([]string{"handshake:send:cif"})

	ln, err := Listen("srt", "127.0.0.1:6003", listenConfig)
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return SUBSCRIBE })
			if err != nil {
				return
			}
			if conn != nil {
				defer conn.Close()
			}
		}
	}()

	dialConfig := DefaultConfig()
	dialConfig.FC = 1000
	dialConfig.Logger = NewLogger([]string{"handshake:send:cif"})

	conn, err := Dial("srt", "127.0.0.1:6003", dialConfig)
	require.NoError(t, err)
	defer conn.Close()

	// Induction and conclusion
	require.Equal(t, []uint32{1000, 1000}, handshakeFlowWindows(dialConfig.Logger))

	// Induction response and conclusion response, the listener doesn't echo the caller's window
	require.Eventually(t, func() bool {
		windows := handshakeFlowWindows(listenConfig.Logger)
		return len(windows) != 0 && windows[len(windows)-1] == 100
	}, time.Second, 10*time.Millisecond)
}

// ackTestReceiver is a receiver with a receive buffer that has room for avail packets.
type ackTestReceiver struct {
	congestion.Receiver
	avail uint32
}

func (r *ackTestReceiver) AvailableBuffer() uint32 {
	return r.avail
}

func (r *ackTestReceiver) PacketRate() (pps, bps, capacity float64) {
	return 0, 0, 0
}

func TestFullACKReportsAvailableBuffer(t *testing.T) {
	recv := &ackTestReceiver{}

	type sentACK struct {
		lite  bool
		seq   uint32
		avail uint32
	}
	sent := []sentACK{}

	c := &srtConn{
		recv:          recv,
		config:        DefaultConfig(),
		logger:        NewLogger(nil),
		ackNumbers:    map[uint32]ackRecord{},
		nextACKNumber: circular.New(1, packet.MAX_TIMESTAMP),
		// The initial RTT of a connection, such that a repeated ACK is suppressed
		rtt: rtt{rtt: 100_000, rttVar: 50_000},
		onSend: func(p packet.Packet) {
			cif := &packet.CIFACK{}
			require.NoError(t, p.UnmarshalCIF(cif))
			sent = append(sent, sentACK{cif.IsLite, cif.LastACKPacketSequenceNumber.Val(), cif.AvailableBufferSize})
		},
	}

	seq := func(n uint32) circular.Number { return circular.New(n, packet.MAX_SEQUENCENUMBER) }

	// A full ACK reports the room in the receive buffer, a repeated one is suppressed
	recv.avail = 5
	c.sendACK(seq(10), false)
	c.sendACK(seq(10), false)
	require.Equal(t, []sentACK{{false, 10, 5}}, sent)

	// The receive buffer is full
	recv.avail = 0
	c.sendACK(seq(11), false)
	require.Equal(t, sentACK{false, 11, 0}, sent[len(sent)-1])

	// As long as it's full, a repeated ACK is still suppressed
	c.sendACK(seq(11), false)
	require.Len(t, sent, 2)

	// When there's room again, a full ACK is sent right away, even if it repeats the last one
	recv.avail = 3
	c.sendACK(seq(11), false)
	require.Equal(t, sentACK{false, 11, 3}, sent[len(sent)-1])

	// A light ACK is sent as a full ACK, when there's room again after a full receive buffer
	recv.avail = 0
	c.sendACK(seq(12), false)
	recv.avail = 4
	c.sendACK(seq(13), true)
	require.Equal(t, sentACK{false, 13, 4}, sent[len(sent)-1])

	// Otherwise it stays light
	c.sendACK(seq(14), true)
	require.True(t, sent[len(sent)-1].lite)
}

func TestFlowWindowProtectsReceiveBuffer(t *testing.T) {
	// The receiver holds the packets of 1 s, but its receive buffer has only room for 31 of them. The sender sends
	// 200 packets per second. Without flow control, the receiver would drop most of them, because they don't fit
	// into its receive buffer. With flow control, the sender holds them back until the receiver has room again.
	// They arrive late and are delivered right away, so none of them is lost.
	synctest.Test(t, func(t *testing.T) {
		clientConfig := DefaultConfig()
		clientConfig.Latency = time.Second

		serverConfig := DefaultConfig()
		serverConfig.Latency = time.Second
		serverConfig.ReceiverBufferSize = 32 * (serverConfig.MSS - UDP_HEADER_SIZE)

		client, server, _ := newMemPairWith(t, clientConfig, serverConfig)

		require.Equal(t, uint64(32), func() uint64 {
			s := &Statistics{}
			client.Stats(s)
			return s.Instantaneous.PktFlowWindow
		}())

		received := 0
		go func() {
			buf := make([]byte, 1316)
			for {
				if _, err := server.Read(buf); err != nil {
					return
				}
				received++
			}
		}()

		payload := make([]byte, 1316)
		for range 600 {
			_, err := client.Write(payload)
			require.NoError(t, err)
			time.Sleep(5 * time.Millisecond)
		}

		// Let everything that can be delivered be delivered
		time.Sleep(5 * time.Second)
		synctest.Wait()

		clientStats := &Statistics{}
		client.Stats(clientStats)
		serverStats := &Statistics{}
		server.Stats(serverStats)

		t.Logf("sent %d, dropped by the sender %d, received %d, dropped by the receiver %d (buffer full %d), delivered %d",
			clientStats.Accumulated.PktSent, clientStats.Accumulated.PktSendDrop,
			serverStats.Accumulated.PktRecv, serverStats.Accumulated.PktRecvDrop, serverStats.Accumulated.PktRecvBufferFull, received)

		require.Zero(t, serverStats.Accumulated.PktRecvBufferFull, "the receive buffer overflowed")
		require.Zero(t, serverStats.Accumulated.PktRecvDrop)

		// The stream didn't stall, all packets have been delivered
		require.Equal(t, 600, received)
		require.Equal(t, uint64(600), clientStats.Accumulated.PktSentUnique)
	})
}
