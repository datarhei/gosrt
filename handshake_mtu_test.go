package srt

import (
	"bytes"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// MTUs that leave no room for the minimal payload. A connection with such an MSS can't work, and the
// sizes derived from it wrap around. With rcvbuf set, an MSS of 28 divides by zero.
var tooSmallMTUs = []uint32{0, UDP_HEADER_SIZE, MIN_MSS_SIZE - 1}

func mtuTestExtension() *packet.CIFHandshakeExtension {
	return &packet.CIFHandshakeExtension{
		SRTVersion: SRT_VERSION,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDSND:    true,
			TSBPDRCV:    true,
			TLPKTDROP:   true,
			PERIODICNAK: true,
			REXMITFLG:   true,
		},
		RecvTSBPDDelay: uint16(DefaultConfig().ReceiverLatency.Milliseconds()),
		SendTSBPDDelay: uint16(DefaultConfig().PeerLatency.Milliseconds()),
	}
}

func TestListenRejectsTooSmallMTU(t *testing.T) {
	for _, mtu := range tooSmallMTUs {
		t.Run(strconv.FormatUint(uint64(mtu), 10), func(t *testing.T) {
			handshakeType, accepted := listenWithMTU(t, mtu)
			require.Equal(t, packet.HandshakeType(REJ_ROGUE), handshakeType)
			require.False(t, accepted, "connection has been accepted")
		})
	}
}

func TestListenAcceptsMinimalMTU(t *testing.T) {
	handshakeType, accepted := listenWithMTU(t, MIN_MSS_SIZE)
	require.Equal(t, packet.HSTYPE_CONCLUSION, handshakeType)
	require.True(t, accepted, "connection hasn't been accepted")
}

// listenWithMTU sends a handshake with the given MTU to a listener with rcvbuf set. It returns the
// type of the listener's answer to the conclusion, and whether a connection has been accepted.
func listenWithMTU(t *testing.T, mtu uint32) (packet.HandshakeType, bool) {
	config := DefaultConfig()
	config.ReceiverBufferSize = 1_000_000

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)

	var accepted atomic.Bool
	listenDone := make(chan struct{})

	go func() {
		defer close(listenDone)
		for {
			conn, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return SUBSCRIBE
			})
			if err != nil {
				return
			}
			if conn != nil {
				accepted.Store(true)
				conn.Close()
			}
		}
	}()

	defer func() {
		ln.Close()
		<-listenDone
	}()

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	send := func(p packet.Packet) {
		var buf bytes.Buffer
		require.NoError(t, p.Marshal(&buf))
		_, err := conn.Write(buf.Bytes())
		require.NoError(t, err)
	}

	inbuf := make([]byte, MAX_MSS_SIZE)
	receive := func(timeout time.Duration) (*packet.CIFHandshake, error) {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(timeout)))
		n, err := conn.Read(inbuf)
		if err != nil {
			return nil, err
		}
		p, err := packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
		require.NoError(t, err)
		require.True(t, p.Header().IsControlPacket)
		require.Equal(t, packet.CTRLTYPE_HANDSHAKE, p.Header().ControlType)
		cif := &packet.CIFHandshake{}
		require.NoError(t, p.UnmarshalCIF(cif))
		return cif, nil
	}

	// Induction
	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(10000, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     MAX_MSS_SIZE,
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 55555,
	}
	sendcif.PeerIP.FromNetAddr(conn.LocalAddr())
	p.MarshalCIF(sendcif)
	send(p)

	recvcif, err := receive(time.Second)
	require.NoError(t, err)

	// Conclusion with the MTU under test
	sendcif.Version = 5
	sendcif.ExtensionField = recvcif.ExtensionField
	sendcif.HandshakeType = packet.HSTYPE_CONCLUSION
	sendcif.SynCookie = recvcif.SynCookie
	sendcif.MaxTransmissionUnitSize = mtu
	sendcif.HasHS = true
	sendcif.SRTHS = mtuTestExtension()
	sendcif.HasSID = true
	sendcif.StreamId = "foobar"
	p.MarshalCIF(sendcif)
	send(p)

	recvcif, err = receive(time.Second)
	require.NoError(t, err)

	if recvcif.HandshakeType.IsRejection() {
		// Nothing else follows a rejection
		_, err := receive(200 * time.Millisecond)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	} else {
		// Accept runs after the answer has been sent
		require.Eventually(t, accepted.Load, time.Second, 10*time.Millisecond)
	}

	return recvcif.HandshakeType, accepted.Load()
}

func TestDialRejectsTooSmallMTU(t *testing.T) {
	for _, mtu := range tooSmallMTUs {
		t.Run(strconv.FormatUint(uint64(mtu), 10), func(t *testing.T) {
			conn, err := dialWithMTU(t, mtu)
			require.Nil(t, conn)
			require.ErrorContains(t, err, "effective MSS too small")
		})
	}
}

func TestDialAcceptsMinimalMTU(t *testing.T) {
	conn, err := dialWithMTU(t, MIN_MSS_SIZE)
	require.NoError(t, err)
	require.NotNil(t, conn)
	conn.Close()
}

// dialWithMTU dials with rcvbuf set to a fake listener that answers the conclusion with the given MTU.
func dialWithMTU(t *testing.T, mtu uint32) (Conn, error) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer ln.Close()

	serverDone := make(chan error, 1)

	go func() {
		buf := make([]byte, MAX_MSS_SIZE)

		answer := func(addr net.Addr, cif *packet.CIFHandshake, destinationSocketId uint32) error {
			p := packet.NewPacket(addr)
			p.Header().IsControlPacket = true
			p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
			p.Header().DestinationSocketId = destinationSocketId
			cif.PeerIP.FromNetAddr(ln.LocalAddr())
			p.MarshalCIF(cif)

			var out bytes.Buffer
			if err := p.Marshal(&out); err != nil {
				return err
			}

			_, err := ln.WriteTo(out.Bytes(), addr)
			return err
		}

		// Other packets are ignored, e.g. a late packet to this port from a connection of an earlier test
		receive := func() (net.Addr, *packet.CIFHandshake, error) {
			for {
				n, addr, err := ln.ReadFrom(buf)
				if err != nil {
					return nil, nil, err
				}
				p, err := packet.NewPacketFromData(addr, buf[:n])
				if err != nil {
					continue
				}
				if !p.Header().IsControlPacket || p.Header().ControlType != packet.CTRLTYPE_HANDSHAKE {
					continue
				}
				cif := &packet.CIFHandshake{}
				return addr, cif, p.UnmarshalCIF(cif)
			}
		}

		// Induction
		addr, recvcif, err := receive()
		if err != nil {
			serverDone <- err
			return
		}
		callerSocketId := recvcif.SRTSocketId

		err = answer(addr, &packet.CIFHandshake{
			Version:                     5,
			ExtensionField:              0x4A17,
			InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
			MaxTransmissionUnitSize:     recvcif.MaxTransmissionUnitSize,
			MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
			HandshakeType:               packet.HSTYPE_INDUCTION,
			SRTSocketId:                 9876,
			SynCookie:                   0xdeadbeef,
		}, callerSocketId)
		if err != nil {
			serverDone <- err
			return
		}

		// Conclusion, answered with the MTU under test
		addr, recvcif, err = receive()
		if err != nil {
			serverDone <- err
			return
		}

		serverDone <- answer(addr, &packet.CIFHandshake{
			Version:                     5,
			ExtensionField:              1,
			InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
			MaxTransmissionUnitSize:     mtu,
			MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
			HandshakeType:               packet.HSTYPE_CONCLUSION,
			SRTSocketId:                 9876,
			HasHS:                       true,
			SRTHS:                       mtuTestExtension(),
		}, callerSocketId)
	}()

	config := DefaultConfig()
	config.ConnectionTimeout = 3 * time.Second
	config.ReceiverBufferSize = 1_000_000

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, <-serverDone)

	return conn, err
}

func TestDialReceiveBufferUsesConfiguredMSS(t *testing.T) {
	// The listener answers with a smaller MTU. As in libsrt, the receive buffer is derived from the configured
	// MSS, such that it matches the flow window that has been announced in the handshake.
	conn, err := dialWithMTU(t, 1000)
	require.NoError(t, err)
	defer conn.Close()

	s := &Statistics{}
	conn.Stats(s)
	require.Equal(t, uint64(1000), s.Instantaneous.ByteMSS)
	require.Equal(t, uint64(1_000_000/1472-1), s.Instantaneous.PktRecvBufSize)
}

func TestListenReceiveBufferUsesConfiguredMSS(t *testing.T) {
	config := DefaultConfig()
	config.ReceiverBufferSize = 1_000_000
	config.Logger = NewLogger([]string{"handshake:send:cif"})

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan Conn, 1)
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return SUBSCRIBE })
		if err == nil {
			accepted <- conn
		}
	}()

	// The caller has a smaller MSS, the listener takes it over
	dialConfig := DefaultConfig()
	dialConfig.MSS = 1000
	dialConfig.PayloadSize = dialConfig.MSS - SRT_HEADER_SIZE - UDP_HEADER_SIZE

	conn, err := Dial("srt", "127.0.0.1:6003", dialConfig)
	require.NoError(t, err)
	defer conn.Close()

	var server Conn
	select {
	case server = <-accepted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "connection hasn't been accepted")
	}
	defer server.Close()

	// As in libsrt, the receive buffer is derived from the configured MSS
	s := &Statistics{}
	server.Stats(s)
	require.Equal(t, uint64(1000), s.Instantaneous.ByteMSS)
	require.Equal(t, uint64(1_000_000/1472-1), s.Instantaneous.PktRecvBufSize)

	// and it matches the flow window that has been announced in the handshake
	windows := handshakeFlowWindows(config.Logger)
	require.NotEmpty(t, windows)
	require.Equal(t, uint32(1_000_000/1472), windows[len(windows)-1])
}

func TestListenAnnouncesNegotiatedMSS(t *testing.T) {
	// The listener has a smaller MSS than the caller. As in libsrt, it announces the smaller MSS in its
	// conclusion response, and the caller takes it over, such that its packets fit.
	listenConfig := DefaultConfig()
	listenConfig.MSS = 1000
	listenConfig.PayloadSize = listenConfig.MSS - SRT_HEADER_SIZE - UDP_HEADER_SIZE

	ln, err := Listen("srt", "127.0.0.1:6003", listenConfig)
	require.NoError(t, err)
	defer ln.Close()

	const writes = 10
	payload := make([]byte, 1456)
	for i := range payload {
		payload[i] = byte(i)
	}

	received := newRecvBuffer(writes * len(payload))
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return PUBLISH })
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 2048)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			received.Write(buf[:n])
		}
	}()

	conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	defer conn.Close()

	s := &Statistics{}
	conn.Stats(s)
	require.Equal(t, uint64(1000), s.Instantaneous.ByteMSS)

	for range writes {
		_, err := conn.Write(payload)
		require.NoError(t, err)
	}

	waitOrFail(t, received.Done(), 5*time.Second, "the listener didn't receive all the data")
	require.Equal(t, bytes.Repeat(payload, writes), []byte(received.String()))
}

// packetSizes connects a caller with dialConfig to a listener with listenConfig, writes data from the sender
// (the caller if callerSends, otherwise the listener) and returns the payload sizes of the packets that arrive.
func packetSizes(t *testing.T, listenConfig, dialConfig Config, callerSends bool, data []byte) []int {
	ln, err := Listen("srt", "127.0.0.1:6003", listenConfig)
	require.NoError(t, err)
	defer ln.Close()

	mode := SUBSCRIBE
	if callerSends {
		mode = PUBLISH
	}

	accepted := make(chan Conn, 1)
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return mode })
		if err == nil {
			accepted <- conn
		}
	}()

	caller, err := Dial("srt", "127.0.0.1:6003", dialConfig)
	require.NoError(t, err)
	defer caller.Close()

	var server Conn
	select {
	case server = <-accepted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "connection hasn't been accepted")
	}
	defer server.Close()

	sender, receiver := server, caller
	if callerSends {
		sender, receiver = caller, server
	}

	_, err = sender.Write(data)
	require.NoError(t, err)

	sizes := []int{}
	total := 0
	for total < len(data) {
		require.NoError(t, receiver.SetReadDeadline(time.Now().Add(2*time.Second)))
		p, err := receiver.ReadPacket()
		require.NoError(t, err)
		sizes = append(sizes, len(p.Data()))
		total += len(p.Data())
	}

	return sizes
}

func TestPayloadSizeIsCappedByTheMSS(t *testing.T) {
	data := make([]byte, 3*1316)

	// The side with the smaller MSS
	smallMSS := func(mss uint32) Config {
		config := DefaultConfig()
		config.MSS = mss
		config.PayloadSize = mss - SRT_HEADER_SIZE - UDP_HEADER_SIZE
		return config
	}

	// The sending side with a configured payload size of 1316 bytes, as for MPEG-TS
	mpegts := DefaultConfig()
	mpegts.PayloadSize = 1316

	// As in libsrt, the configured payload size is kept if it fits into the negotiated MSS ...
	require.Equal(t, []int{1316, 1316, 1316}, packetSizes(t, smallMSS(1400), mpegts, true, data), "caller")
	require.Equal(t, []int{1316, 1316, 1316}, packetSizes(t, mpegts, smallMSS(1400), false, data), "listener")

	// ... and capped if it doesn't
	require.Equal(t, []int{956, 956, 956, 956, 124}, packetSizes(t, smallMSS(1000), mpegts, true, data), "caller")
	require.Equal(t, []int{956, 956, 956, 956, 124}, packetSizes(t, mpegts, smallMSS(1000), false, data), "listener")
}
