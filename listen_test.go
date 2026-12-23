package srt

import (
	"bytes"
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"

	"github.com/stretchr/testify/require"
)

func TestListenReuse(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	ln.Close()

	ln, err = Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	ln.Close()
}

func TestListenerControl(t *testing.T) {
	called := false

	config := DefaultConfig()
	config.ListenerControl = func(network, address string, c syscall.RawConn) error {
		called = true
		return nil
	}

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer ln.Close()

	require.True(t, called, "ListenerControl callback was not invoked")
}

func TestListen(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				require.Equal(t, "foobar", req.StreamId())
				require.False(t, req.IsEncrypted())

				return SUBSCRIBE
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	config := DefaultConfig()
	config.StreamId = "foobar"

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)

	err = conn.Close()
	require.NoError(t, err)

	ln.Close()
}

func TestListenCrypt(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				require.Equal(t, "foobar", req.StreamId())
				require.True(t, req.IsEncrypted())

				if req.SetPassphrase("zaboofzaboof") != nil {
					return REJECT
				}

				return SUBSCRIBE
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	config := DefaultConfig()
	config.StreamId = "foobar"
	config.Passphrase = "zaboofzaboof"

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)

	err = conn.Close()
	require.NoError(t, err)

	config.Passphrase = "raboofraboof"

	_, err = Dial("srt", "127.0.0.1:6003", config)
	require.Error(t, err)

	ln.Close()
}

// The listener can raise the latency of a single connection request above its
// own config. Each direction negotiates to the larger side, so a caller asking
// for 120ms gets the 500ms the listener set on its request, while a request the
// listener leaves alone keeps 120ms.
func TestListenRequestLatency(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenDone := make(chan struct{})
	go func() {
		defer close(listenDone)

		for {
			req, err := ln.Accept2()
			if err != nil {
				return
			}

			switch req.StreamId() {
			case "receiver":
				req.SetReceiverLatency(500 * time.Millisecond)
			case "peer":
				req.SetPeerLatency(500 * time.Millisecond)
			}

			if _, err := req.Accept(); err != nil {
				t.Errorf("accept %q: %v", req.StreamId(), err)
			}
		}
	}()
	defer func() {
		ln.Close()
		<-listenDone
	}()

	for _, tc := range []struct {
		streamId string
		send     uint64 // the caller's MsSendTsbPdDelay: the listener's receiver latency
		recv     uint64 // the caller's MsRecvTsbPdDelay: the listener's peer latency
	}{
		{streamId: "receiver", send: 500, recv: 120},
		{streamId: "peer", send: 120, recv: 500},
		{streamId: "default", send: 120, recv: 120},
	} {
		config := DefaultConfig()
		config.StreamId = tc.streamId
		config.Latency = 120 * time.Millisecond

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		require.NoError(t, err, tc.streamId)

		stats := Statistics{}
		conn.Stats(&stats)
		conn.Close()

		require.Equal(t, tc.send, stats.Instantaneous.MsSendTsbPdDelay, tc.streamId)
		require.Equal(t, tc.recv, stats.Instantaneous.MsRecvTsbPdDelay, tc.streamId)
	}
}

// The handshake carries latencies as 16 bits of milliseconds, so the setters
// clamp instead of letting the value wrap around.
func TestListenRequestLatencyClamp(t *testing.T) {
	for _, tc := range []struct {
		latency, want time.Duration
	}{
		{latency: -time.Second, want: 0},
		{latency: 0, want: 0},
		{latency: 500 * time.Millisecond, want: 500 * time.Millisecond},
		{latency: 65535 * time.Millisecond, want: 65535 * time.Millisecond},
		{latency: 70 * time.Second, want: 65535 * time.Millisecond},
	} {
		req := &connRequest{}
		req.SetReceiverLatency(tc.latency)
		req.SetPeerLatency(tc.latency)

		require.Equal(t, tc.want, req.config.ReceiverLatency, tc.latency.String())
		require.Equal(t, tc.want, req.config.PeerLatency, tc.latency.String())
	}
}

func TestListenHSV4(t *testing.T) {
	start := time.Now()

	lc := net.ListenConfig{
		Control: ListenControl(DefaultConfig()),
	}

	lp, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:6003")
	require.NoError(t, err)

	pc := lp.(*net.UDPConn)

	listenWg := sync.WaitGroup{}

	packets := make(chan packet.Packet, 16)

	listenWg.Add(1)

	go func() {
		buffer := make([]byte, MAX_MSS_SIZE)
		listenWg.Done()
		for {
			n, addr, err := pc.ReadFrom(buffer)
			if err != nil {
				return
			}

			p, err := packet.NewPacketFromData(addr, buffer[:n])
			require.NoError(t, err)

			if p.Header().ControlType != packet.CTRLTYPE_HANDSHAKE {
				continue
			}

			packets <- p
		}
	}()

	listenWg.Wait()

	go func() {
		conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
		if err != nil {
			if err == ErrClientClosed {
				return
			}
			require.NoError(t, err)
		}
		require.NotNil(t, conn)

		conn.Close()
	}()

	p := <-packets

	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, uint32(4), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(2), recvcif.ExtensionField)
	require.Equal(t, packet.HSTYPE_INDUCTION, recvcif.HandshakeType)
	require.Empty(t, recvcif.SynCookie)

	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = recvcif.SRTSocketId

	sendcif := &packet.CIFHandshake{
		IsRequest:                   false,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
		MaxTransmissionUnitSize:     recvcif.MaxTransmissionUnitSize,
		MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 recvcif.SRTSocketId,
		SynCookie:                   1234,
	}

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	var data bytes.Buffer

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.WriteTo(data.Bytes(), p.Header().Addr)

	p = <-packets

	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, uint32(4), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(2), recvcif.ExtensionField)
	require.Equal(t, packet.HSTYPE_CONCLUSION, recvcif.HandshakeType)
	require.Equal(t, sendcif.SynCookie, recvcif.SynCookie)

	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = recvcif.SRTSocketId

	sendcif = recvcif
	sendcif.IsRequest = false
	sendcif.SRTSocketId = 9876
	sendcif.SynCookie = 0

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	data.Reset()

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.WriteTo(data.Bytes(), p.Header().Addr)

	pc.Close()
}

func TestListenHSV5(t *testing.T) {
	start := time.Now()

	lc := net.ListenConfig{
		Control: ListenControl(DefaultConfig()),
	}

	lp, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:6003")
	require.NoError(t, err)

	pc := lp.(*net.UDPConn)

	listenWg := sync.WaitGroup{}

	packets := make(chan packet.Packet, 16)

	listenWg.Add(1)

	go func() {
		buffer := make([]byte, MAX_MSS_SIZE)
		listenWg.Done()
		for {
			n, addr, err := pc.ReadFrom(buffer)
			if err != nil {
				return
			}

			p, err := packet.NewPacketFromData(addr, buffer[:n])
			require.NoError(t, err)

			if p.Header().ControlType != packet.CTRLTYPE_HANDSHAKE {
				continue
			}

			packets <- p
		}
	}()

	listenWg.Wait()

	go func() {
		config := DefaultConfig()
		config.StreamId = "foobar"
		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if err != nil {
			if err == ErrClientClosed {
				return
			}
			require.NoError(t, err)
		}
		require.NotNil(t, conn)

		conn.Close()
	}()

	p := <-packets

	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, uint32(4), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(2), recvcif.ExtensionField)
	require.Equal(t, packet.HSTYPE_INDUCTION, recvcif.HandshakeType)
	require.Empty(t, recvcif.SynCookie)

	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = recvcif.SRTSocketId

	sendcif := &packet.CIFHandshake{
		IsRequest:                   false,
		Version:                     5,
		EncryptionField:             0,
		ExtensionField:              0x4A17,
		InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
		MaxTransmissionUnitSize:     recvcif.MaxTransmissionUnitSize,
		MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 recvcif.SRTSocketId,
		SynCookie:                   1234,
	}

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	var data bytes.Buffer

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.WriteTo(data.Bytes(), p.Header().Addr)

	p = <-packets

	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, uint32(5), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(5), recvcif.ExtensionField)
	require.Equal(t, packet.HSTYPE_CONCLUSION, recvcif.HandshakeType)
	require.Equal(t, sendcif.SynCookie, recvcif.SynCookie)

	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = recvcif.SRTSocketId

	sendcif = recvcif
	sendcif.IsRequest = false
	sendcif.SRTSocketId = 9876
	sendcif.SynCookie = 0

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	data.Reset()

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.WriteTo(data.Bytes(), p.Header().Addr)

	pc.Close()
}

func TestListenAsync(t *testing.T) {
	const parallelCount = 2
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	var (
		// All streams are pending
		pendingWg  sync.WaitGroup
		pendingSet sync.Map // Set of which streams are pending
		// All streams are connected
		connectedWg sync.WaitGroup
		// All listener goroutines are stopped
		listenerWg sync.WaitGroup
	)
	listenerWg.Add(parallelCount)
	pendingWg.Add(parallelCount)
	connectedWg.Add(parallelCount)
	for i := range parallelCount {
		go func() {
			defer listenerWg.Done()
			for {
				_, _, err := ln.Accept(func(req ConnRequest) ConnType {
					// Only call Done() if we're the first request for this stream
					if _, ok := pendingSet.Swap(req.StreamId(), struct{}{}); !ok {
						pendingWg.Done()
					}
					// Wait for all streams to be pending Before returning
					pendingWg.Wait()
					return PUBLISH
				})
				if err == ErrListenerClosed {
					return
				}
				require.NoError(t, err)
			}
		}()

		go func(streamId string) {
			config := DefaultConfig()
			config.StreamId = streamId
			conn, err := Dial("srt", "127.0.0.1:6003", config)
			require.NoError(t, err)
			connectedWg.Done()
			conn.Close()
		}(strconv.Itoa(i))
	}

	// Wait for all streams to be connected
	connectedWg.Wait()
	ln.Close()
	listenerWg.Wait()
}

func TestListenHSV5MissingExtension(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenDone := make(chan struct{})
	defer func() { <-listenDone }()

	go func() {
		defer close(listenDone)
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return SUBSCRIBE
			})
			if err != nil {
				break
			}
		}
	}()

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	// send induction request
	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0
	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(10000, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     MAX_MSS_SIZE,
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 55555,
		SynCookie:                   0,
	}
	sendcif.PeerIP.FromNetAddr(conn.LocalAddr())
	p.MarshalCIF(sendcif)
	var buf bytes.Buffer
	err = p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// read induction response
	inbuf := make([]byte, MAX_MSS_SIZE)
	n, err := conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	// send conclusion
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0 // recvcif.SRTSocketId
	sendcif.Version = 5
	sendcif.ExtensionField = recvcif.ExtensionField
	sendcif.HandshakeType = packet.HSTYPE_CONCLUSION
	sendcif.SynCookie = recvcif.SynCookie
	sendcif.HasSID = true
	sendcif.StreamId = "foobar"
	p.MarshalCIF(sendcif)
	buf.Reset()
	err = p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// read error
	n, err = conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)
	require.Equal(t, recvcif.HandshakeType, packet.HandshakeType(REJ_ROGUE))

	ln.Close()
}

func TestListenParallelRequests(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenDone := make(chan struct{})
	defer func() { <-listenDone }()

	var reqReady sync.WaitGroup
	reqReady.Add(4)

	var serverSideConnReady sync.WaitGroup
	serverSideConnReady.Add(4)

	go func() {
		defer close(listenDone)

		for {
			req, err := ln.Accept2()
			if err != nil {
				break
			}

			reqReady.Done()

			go func() {
				defer serverSideConnReady.Done()

				// wait for all requests to be pending
				reqReady.Wait()

				conn, err := req.Accept()
				require.NoError(t, err)
				conn.Close()
			}()
		}
	}()

	var clientSideConnReady sync.WaitGroup

	for range 4 {
		clientSideConnReady.Go(func() {
			config := DefaultConfig()
			config.StreamId = "foobar"

			conn, err := Dial("srt", "127.0.0.1:6003", config)
			require.NoError(t, err)

			err = conn.Close()
			require.NoError(t, err)
		})
	}

	serverSideConnReady.Wait()
	clientSideConnReady.Wait()

	ln.Close()
}

func TestListenMultipleIPs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Skipping test: this test only runs on Linux")
	}

	ln, err := Listen("srt", "0.0.0.0:6003", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)

		req, err := ln.Accept2()
		require.NoError(t, err)

		conn, err := req.Accept()
		require.NoError(t, err)
		defer conn.Close()

		localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
		require.True(t, ok)
		require.Equal(t, "127.0.0.2", localAddr.IP.String())
	}()

	// Dial to the secondary loopback address. Without the fix the listener
	// responds from 127.0.0.1 (kernel routing choice), which the client's
	// connected socket discards, causing Dial to time out.
	clientConn, err := Dial("srt", "127.0.0.2:6003", DefaultConfig())
	require.NoError(t, err)
	defer clientConn.Close()

	<-serverDone
}

// TestListenAcceptAndResendConclusionResponse: a caller repeats its conclusion handshake if the response got lost.
// As in libsrt, the listener sends the response of the connection it already accepted again, and doesn't create
// a second connection.
func TestListenAcceptAndResendConclusionResponse(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	var accepted atomic.Int32
	firstAccepted := make(chan struct{})

	listenDone := make(chan struct{})
	defer func() { <-listenDone }()

	defer ln.Close()

	go func() {
		defer close(listenDone)

		for {
			req, err := ln.Accept2()
			if err != nil {
				break
			}

			conn, err := req.Accept()
			require.NoError(t, err)
			defer conn.Close()

			if accepted.Add(1) == 1 {
				close(firstAccepted)
			}
		}
	}()

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	// write induction request
	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0
	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(10000, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     MAX_MSS_SIZE,
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 55555,
		SynCookie:                   0,
	}
	sendcif.PeerIP.FromNetAddr(conn.LocalAddr())
	p.MarshalCIF(sendcif)
	var buf bytes.Buffer
	err = p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// read induction response
	inbuf := make([]byte, MAX_MSS_SIZE)
	n, err := conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	// write conclusion request
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0
	sendcif.Version = 5
	sendcif.ExtensionField = recvcif.ExtensionField
	sendcif.HandshakeType = packet.HSTYPE_CONCLUSION
	sendcif.SRTSocketId = 234425644
	sendcif.SynCookie = recvcif.SynCookie
	sendcif.HasHS = true
	sendcif.SRTHS = &packet.CIFHandshakeExtension{
		SRTVersion: SRT_VERSION,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDSND:      true,
			TSBPDRCV:      true,
			CRYPT:         true,
			TLPKTDROP:     true,
			PERIODICNAK:   true,
			REXMITFLG:     true,
			STREAM:        false,
			PACKET_FILTER: false,
		},
		RecvTSBPDDelay: uint16(120),
		SendTSBPDDelay: uint16(120),
	}
	sendcif.HasSID = true
	sendcif.StreamId = "foobar"
	p.MarshalCIF(sendcif)
	buf.Reset()
	err = p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// read conclusion response
	n, err = conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)
	require.Equal(t, packet.HSTYPE_CONCLUSION, recvcif.HandshakeType)
	require.False(t, recvcif.IsRequest)
	socketId := recvcif.SRTSocketId

	<-firstAccepted

	// write conclusion request, again, as if the response got lost
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// The response of the accepted connection is sent again
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, err = conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)
	require.Equal(t, packet.HSTYPE_CONCLUSION, recvcif.HandshakeType)
	require.False(t, recvcif.IsRequest)
	require.Equal(t, socketId, recvcif.SRTSocketId, "the response is from another connection")

	// No second connection is accepted
	require.Never(t, func() bool { return accepted.Load() > 1 }, 200*time.Millisecond, 10*time.Millisecond)
}

func TestListenDualStackWildcardAcceptsIPv4(t *testing.T) {
	// A bare ":port" listener is a dual-stack AF_INET6 socket. An IPv4 caller
	// must still complete the handshake.
	//
	// It did not on Darwin: the reply is sent with an ancillary control message
	// to pin the source address, and sendmsg rejects that for an IPv4
	// destination on an AF_INET6 socket with EINVAL. The error was discarded, so
	// the caller saw only "connection timeout. server didn't respond" and the
	// server logged nothing at all -- HandleConnect was never reached.
	//
	// Passes on Linux before and after; this is the platform-independent
	// assertion that catches it where it happens.
	ln, err := Listen("srt", ":6004", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)

		req, err := ln.Accept2()
		require.NoError(t, err)

		conn, err := req.Accept()
		require.NoError(t, err)
		conn.Close()
	}()

	clientConn, err := Dial("srt", "127.0.0.1:6004", DefaultConfig())
	require.NoError(t, err)
	clientConn.Close()

	<-serverDone
}

// handshakeConclusion performs an induction + conclusion handshake over conn
// with the given caller socket ID and returns the conclusion packet bytes, so
// the caller can retransmit it.
func handshakeConclusion(t *testing.T, conn net.Conn, socketId uint32) []byte {
	t.Helper()

	// send induction request
	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0
	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(10000, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     MAX_MSS_SIZE,
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 socketId,
		SynCookie:                   0,
	}
	sendcif.PeerIP.FromNetAddr(conn.LocalAddr())
	p.MarshalCIF(sendcif)
	var buf bytes.Buffer
	err := p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// read induction response
	inbuf := make([]byte, 1024)
	n, err := conn.Read(inbuf)
	require.NoError(t, err)
	p, err = packet.NewPacketFromData(conn.RemoteAddr(), inbuf[:n])
	require.NoError(t, err)
	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	// send conclusion
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = 0
	p.Header().DestinationSocketId = 0
	sendcif.Version = 5
	sendcif.ExtensionField = recvcif.ExtensionField
	sendcif.HandshakeType = packet.HSTYPE_CONCLUSION
	sendcif.SynCookie = recvcif.SynCookie
	sendcif.HasHS = true
	sendcif.SRTHS = &packet.CIFHandshakeExtension{
		SRTVersion: SRT_VERSION,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDSND:      true,
			TSBPDRCV:      true,
			CRYPT:         true, // must always set to true
			TLPKTDROP:     true,
			PERIODICNAK:   true,
			REXMITFLG:     true,
			STREAM:        false,
			PACKET_FILTER: false,
		},
		RecvTSBPDDelay: uint16(120),
		SendTSBPDDelay: uint16(120),
	}
	sendcif.HasSID = true
	sendcif.StreamId = "foobar"
	p.MarshalCIF(sendcif)
	buf.Reset()
	err = p.Marshal(&buf)
	require.NoError(t, err)
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	return append([]byte(nil), buf.Bytes()...)
}

// countConnRequests collects connection requests on ln until it is closed,
// keeping them pending meanwhile (as a slow application would), then rejects
// them and reports how many arrived.
func countConnRequests(ln Listener) (<-chan int, func()) {
	done := make(chan int, 1)

	go func() {
		var reqs []ConnRequest
		for {
			req, err := ln.Accept2()
			if err != nil {
				break
			}
			reqs = append(reqs, req)
		}
		for _, req := range reqs {
			req.Reject(REJ_CLOSE)
		}
		done <- len(reqs)
	}()

	return done, func() { ln.Close() }
}

// A caller that does not get a timely answer retransmits its conclusion
// handshake from the same socket. Only one connection request must result.
func TestListenDiscardRepeatedHandshakes(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	requests, stop := countConnRequests(ln)

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	conclusion := handshakeConclusion(t, conn, 55555)

	for range 3 {
		_, err = conn.Write(conclusion)
		require.NoError(t, err)
	}

	time.Sleep(500 * time.Millisecond)
	stop()

	require.Equal(t, 1, <-requests)
}

// Two independent callers (different remote address) may legitimately pick the
// same caller socket ID, e.g. two devices running the same encoder app. The
// listener must not mistake the second one for a retransmission of the first.
func TestListenDistinctPeersSameSocketId(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	requests, stop := countConnRequests(ln)

	for range 2 {
		conn, err := net.Dial("udp", "127.0.0.1:6003")
		require.NoError(t, err)
		defer conn.Close()

		handshakeConclusion(t, conn, 55555)
	}

	time.Sleep(500 * time.Millisecond)
	stop()

	require.Equal(t, 2, <-requests)
}

func TestListenHostName(t *testing.T) {
	// A host name is resolved, as before v0.11.0
	ln, err := Listen("srt", "localhost:6122", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan Conn, 1)
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return SUBSCRIBE })
		if err == nil {
			accepted <- conn
		}
	}()

	conn, err := Dial("srt", ln.Addr().String(), DefaultConfig())
	require.NoError(t, err)
	defer conn.Close()

	select {
	case server := <-accepted:
		server.Close()
	case <-time.After(2 * time.Second):
		require.FailNow(t, "connection hasn't been accepted")
	}

	// An address without a port is still invalid
	_, err = Listen("srt", "localhost", DefaultConfig())
	require.ErrorContains(t, err, "listen: invalid address")
}

// A datagram larger than the MSS must be dropped without ending the listener.
// On Windows, the read of such a datagram used to fail and close the listener.
// Elsewhere it was truncated to the MSS and processed.
func TestListenOversizedDatagram(t *testing.T) {
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"packet:recv:error"})

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer ln.Close()

	go ln.Accept(func(req ConnRequest) ConnType {
		return SUBSCRIBE
	})

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	// induction request, padded beyond the MSS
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
	var buf bytes.Buffer
	err = p.Marshal(&buf)
	require.NoError(t, err)
	buf.Write(make([]byte, 2000-buf.Len()))
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	// no induction response
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = conn.Read(make([]byte, 2048))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// the dropped datagram is logged
	select {
	case l := <-config.Logger.Listen():
		require.Equal(t, "packet:recv:error", l.Topic)
		require.Contains(t, l.Message, "dropped a datagram of 2000 bytes")
	case <-time.After(time.Second):
		require.FailNow(t, "the dropped datagram hasn't been logged")
	}

	c, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	c.Close()
}

func TestListenMTUTooSmall(t *testing.T) {
	for _, mtu := range []uint32{0, MIN_MSS_SIZE - 1} {
		t.Run(strconv.Itoa(int(mtu)), func(t *testing.T) {
			require.Equal(t, packet.HandshakeType(REJ_ROGUE), rejectedConclusion(t, &packet.CIFHandshake{
				Version: 4, ExtensionField: 2, MaxTransmissionUnitSize: mtu,
			}))
		})
	}
}

func TestListenRejectsGroup(t *testing.T) {
	require.Equal(t, packet.HandshakeType(REJ_GROUP), rejectedConclusion(t, groupConclusion()))
}

// rejectedConclusion passes a conclusion request to a listener. It requires that there's no connection request for
// the application, and returns the type of the listener's response.
func rejectedConclusion(t *testing.T, cif *packet.CIFHandshake) packet.HandshakeType {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	c := newConclusionCaller(t, ln.(*listener), cif)
	require.Nil(t, c.send())

	return c.response().HandshakeType
}

// conclusionCaller passes a conclusion request to a listener, as often as needed.
type conclusionCaller struct {
	t    *testing.T
	ln   *listener
	peer net.PacketConn
	cif  *packet.CIFHandshake
}

func newConclusionCaller(t *testing.T, ln *listener, cif *packet.CIFHandshake) *conclusionCaller {
	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { peer.Close() })

	cif.InitialPacketSequenceNumber = circular.New(0, packet.MAX_SEQUENCENUMBER)
	cif.MaxFlowWindowSize = 25600
	cif.HandshakeType = packet.HSTYPE_CONCLUSION
	cif.SRTSocketId = 55555
	cif.SynCookie = ln.syncookie.Get(peer.LocalAddr().String())

	return &conclusionCaller{t: t, ln: ln, peer: peer, cif: cif}
}

// send returns the request for the application, or nil if there's none.
func (c *conclusionCaller) send() *connRequest {
	p := packet.NewPacket(c.peer.LocalAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.MarshalCIF(c.cif)

	return newConnRequest(c.ln, p)
}

// response returns the next response of the listener.
func (c *conclusionCaller) response() *packet.CIFHandshake {
	c.t.Helper()

	require.NoError(c.t, c.peer.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, MAX_MSS_SIZE)
	n, _, err := c.peer.ReadFrom(buf)
	require.NoError(c.t, err)
	p, err := packet.NewPacketFromData(c.ln.addr, buf[:n])
	require.NoError(c.t, err)
	cif := &packet.CIFHandshake{}
	require.NoError(c.t, p.UnmarshalCIF(cif))

	return cif
}

// encryptedRequest listens with listenConfig, dials with dialConfig, and handles the request with the given
// passphrase (none if empty). It returns the result of Dial and of ConnRequest.Accept.
func encryptedRequest(t *testing.T, listenConfig, dialConfig Config, passphrase string) (Conn, error, Conn, error) {
	ln, err := Listen("srt", "127.0.0.1:6003", listenConfig)
	require.NoError(t, err)
	t.Cleanup(ln.Close)

	type result struct {
		conn Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		req, err := ln.Accept2()
		if err != nil {
			accepted <- result{nil, err}
			return
		}
		if len(passphrase) != 0 {
			req.SetPassphrase(passphrase)
		}
		conn, err := req.Accept()
		accepted <- result{conn, err}
	}()

	caller, callerErr := Dial("srt", "127.0.0.1:6003", dialConfig)
	if caller != nil {
		t.Cleanup(func() { caller.Close() })
	}

	select {
	case r := <-accepted:
		if r.conn != nil {
			t.Cleanup(func() { r.conn.Close() })
		}
		return caller, callerErr, r.conn, r.err
	case <-time.After(2 * time.Second):
		require.FailNow(t, "the request hasn't been handled")
		return nil, nil, nil, nil
	}
}

func TestListenEnforcedEncryption(t *testing.T) {
	encrypted := DefaultConfig()
	encrypted.Passphrase = "foobarfoobar"

	t.Run("no passphrase", func(t *testing.T) {
		_, callerErr, _, acceptErr := encryptedRequest(t, DefaultConfig(), encrypted, "")
		require.ErrorIs(t, acceptErr, ErrKeyMaterial)
		require.EqualError(t, callerErr, rejection(REJ_UNSECURE))
	})

	t.Run("wrong passphrase", func(t *testing.T) {
		_, callerErr, _, acceptErr := encryptedRequest(t, DefaultConfig(), encrypted, "barfoobarfoo")
		require.ErrorIs(t, acceptErr, ErrKeyMaterial)
		require.EqualError(t, callerErr, rejection(REJ_BADSECRET))
	})

	t.Run("right passphrase", func(t *testing.T) {
		_, callerErr, _, acceptErr := encryptedRequest(t, DefaultConfig(), encrypted, "foobarfoobar")
		require.NoError(t, acceptErr)
		require.NoError(t, callerErr)
	})

	notEnforced := DefaultConfig()
	notEnforced.EnforcedEncryption = false

	t.Run("no passphrase, not enforced", func(t *testing.T) {
		// The listener accepts the connection and tells the caller that it has no passphrase. A caller with
		// enforced encryption fails.
		_, callerErr, _, acceptErr := encryptedRequest(t, notEnforced, encrypted, "")
		require.NoError(t, acceptErr)
		require.ErrorIs(t, callerErr, ErrKeyMaterial)
		require.ErrorContains(t, callerErr, "the peer has no passphrase")
	})

	t.Run("no passphrase, not enforced on both sides", func(t *testing.T) {
		// The connection is established, but the listener has no key, so it drops the caller's packets
		encryptedNotEnforced := encrypted
		encryptedNotEnforced.EnforcedEncryption = false

		caller, callerErr, server, acceptErr := encryptedRequest(t, notEnforced, encryptedNotEnforced, "")
		require.NoError(t, acceptErr)
		require.NoError(t, callerErr)

		_, err := caller.Write([]byte("payload"))
		require.NoError(t, err)

		require.Eventually(t, func() bool {
			s := &Statistics{}
			server.Stats(s)
			return s.Accumulated.PktRecvUndecrypt == 1
		}, time.Second, 10*time.Millisecond)

		require.NoError(t, server.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
		_, err = server.Read(make([]byte, 2048))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	})
}
