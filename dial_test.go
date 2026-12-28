package srt

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"

	"github.com/stretchr/testify/require"
)

func TestDialReject(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return REJECT
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.Error(t, err)
	require.Nil(t, conn)

	ln.Close()
}

func TestDialRejectionError(t *testing.T) {
	tests := []struct {
		name   string
		reason RejectionReason
		err    string
	}{
		{
			name:   "rejection reason",
			reason: REJ_PEER,
			err:    "connection rejected: REJECT (1002)",
		},
		{
			name:   "extended rejection reason",
			reason: REJX_UNAUTHORIZED,
			err:    "connection rejected: REJECT (1401)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
			require.NoError(t, err)
			defer ln.Close()

			go func() {
				req, err := ln.Accept2()
				if err != nil {
					// Without a rejection, the dial times out with another error
					return
				}

				req.Reject(tc.reason)
			}()

			conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
			require.EqualError(t, err, tc.err)
			require.Nil(t, conn)

			var rejection *RejectionError
			require.ErrorAs(t, err, &rejection)
			require.Equal(t, tc.reason, rejection.Reason)
		})
	}
}

func TestDialOK(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return SUBSCRIBE
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	err = conn.Close()
	require.NoError(t, err)

	ln.Close()
}

func TestDialWithContextCancel(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	inductionSeen := make(chan struct{})
	go func() {
		buf := make([]byte, MAX_MSS_SIZE)
		_, _, err := ln.ReadFrom(buf)
		if err == nil {
			close(inductionSeen)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() {
		_, err := DialWithContext(ctx, "srt", ln.LocalAddr().String(), DefaultConfig())
		result <- err
	}()

	select {
	case <-inductionSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for induction packet")
	}

	cancel()

	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled dial")
	}
}

func TestDialV4(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return SUBSCRIBE
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	start := time.Now()

	raddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:6003")
	require.NoError(t, err)

	pc, err := net.DialUDP("udp", nil, raddr)
	require.NoError(t, err)

	packets := make(chan packet.Packet, 16)

	listenWg.Add(1)

	go func() {
		buffer := make([]byte, MAX_MSS_SIZE)
		listenWg.Done()
		for {
			n, _, err := pc.ReadFrom(buffer)
			if err != nil {
				return
			}

			p, err := packet.NewPacketFromData(pc.RemoteAddr(), buffer[:n])
			require.NoError(t, err)

			packets <- p
		}
	}()

	p := packet.NewPacket(pc.RemoteAddr())

	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0
	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = 0

	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500, // MTU size
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 1234,
		SynCookie:                   0,
	}

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	var data bytes.Buffer

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.Write(data.Bytes())

	p = <-packets

	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, false, recvcif.IsRequest)
	require.Equal(t, uint32(5), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(0x4A17), recvcif.ExtensionField)
	require.Equal(t, sendcif.InitialPacketSequenceNumber, recvcif.InitialPacketSequenceNumber)
	require.Equal(t, sendcif.MaxTransmissionUnitSize, recvcif.MaxTransmissionUnitSize)
	require.Equal(t, sendcif.MaxFlowWindowSize, recvcif.MaxFlowWindowSize)
	require.Equal(t, sendcif.HandshakeType, recvcif.HandshakeType)
	require.NotEmpty(t, recvcif.SynCookie)

	sendcif.HandshakeType = packet.HSTYPE_CONCLUSION
	sendcif.SynCookie = recvcif.SynCookie

	p.MarshalCIF(sendcif)

	p.Header().IsControlPacket = true

	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0

	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = 0

	data.Reset()

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.Write(data.Bytes())

	p = <-packets

	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, false, recvcif.IsRequest)
	require.Equal(t, uint32(4), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(2), recvcif.ExtensionField)
	require.Equal(t, sendcif.InitialPacketSequenceNumber, recvcif.InitialPacketSequenceNumber)
	require.Equal(t, sendcif.MaxTransmissionUnitSize, recvcif.MaxTransmissionUnitSize)
	// The listener announces its own flow window, the size of its receive buffer
	require.Equal(t, uint32(DEFAULT_RCVBUF_PACKETS), recvcif.MaxFlowWindowSize)
	require.Equal(t, sendcif.HandshakeType, recvcif.HandshakeType)
	require.Empty(t, recvcif.SynCookie)

	require.False(t, recvcif.HasHS)
	require.False(t, recvcif.HasKM)
	require.False(t, recvcif.HasSID)

	pc.Close()
	ln.Close()
}

func TestDialV5(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)

	listenWg := sync.WaitGroup{}
	listenWg.Add(1)

	go func(ln Listener) {
		listenWg.Done()
		for {
			_, _, err := ln.Accept(func(req ConnRequest) ConnType {
				return SUBSCRIBE
			})

			if err == ErrListenerClosed {
				return
			}

			require.NoError(t, err)
		}
	}(ln)

	listenWg.Wait()

	start := time.Now()

	raddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:6003")
	require.NoError(t, err)

	pc, err := net.DialUDP("udp", nil, raddr)
	require.NoError(t, err)

	packets := make(chan packet.Packet, 16)

	listenWg.Add(1)

	go func() {
		buffer := make([]byte, MAX_MSS_SIZE)
		listenWg.Done()
		for {
			n, _, err := pc.ReadFrom(buffer)
			if err != nil {
				return
			}

			p, err := packet.NewPacketFromData(pc.RemoteAddr(), buffer[:n])
			require.NoError(t, err)

			packets <- p
		}
	}()

	p := packet.NewPacket(pc.RemoteAddr())

	p.Header().IsControlPacket = true

	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0

	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = 0

	sendcif := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500, // MTU size
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 1234,
		SynCookie:                   0,
	}

	sendcif.PeerIP.FromNetAddr(pc.LocalAddr())

	p.MarshalCIF(sendcif)

	var data bytes.Buffer

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.Write(data.Bytes())

	p = <-packets

	recvcif := &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, false, recvcif.IsRequest)
	require.Equal(t, uint32(5), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(0x4A17), recvcif.ExtensionField)
	require.Equal(t, sendcif.InitialPacketSequenceNumber, recvcif.InitialPacketSequenceNumber)
	require.Equal(t, sendcif.MaxTransmissionUnitSize, recvcif.MaxTransmissionUnitSize)
	require.Equal(t, sendcif.MaxFlowWindowSize, recvcif.MaxFlowWindowSize)
	require.Equal(t, sendcif.HandshakeType, recvcif.HandshakeType)
	require.NotEmpty(t, recvcif.SynCookie)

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

	p.Header().IsControlPacket = true

	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.Header().SubType = 0
	p.Header().TypeSpecific = 0

	p.Header().Timestamp = uint32(time.Since(start).Microseconds())
	p.Header().DestinationSocketId = 0

	data.Reset()

	err = p.Marshal(&data)
	require.NoError(t, err)

	pc.Write(data.Bytes())

	p = <-packets

	recvcif = &packet.CIFHandshake{}
	err = p.UnmarshalCIF(recvcif)
	require.NoError(t, err)

	require.Equal(t, false, recvcif.IsRequest)
	require.Equal(t, uint32(5), recvcif.Version)
	require.Equal(t, uint16(0), recvcif.EncryptionField)
	require.Equal(t, uint16(5), recvcif.ExtensionField)
	require.Equal(t, sendcif.InitialPacketSequenceNumber, recvcif.InitialPacketSequenceNumber)
	require.Equal(t, sendcif.MaxTransmissionUnitSize, recvcif.MaxTransmissionUnitSize)
	// The listener announces its own flow window, the size of its receive buffer
	require.Equal(t, uint32(DEFAULT_RCVBUF_PACKETS), recvcif.MaxFlowWindowSize)
	require.Equal(t, sendcif.HandshakeType, recvcif.HandshakeType)
	require.Empty(t, recvcif.SynCookie)

	require.True(t, recvcif.HasHS)
	require.Equal(t, recvcif.SRTHS, sendcif.SRTHS)
	require.False(t, recvcif.HasKM)
	require.True(t, recvcif.HasSID)
	require.Equal(t, recvcif.StreamId, sendcif.StreamId)

	pc.Close()
	ln.Close()
}

// test support for servers based on libsrt <= 1.3.0
// in which DestinationSocketId of the CONCLUSION response is always zero.
func TestDialV5Pre130(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer ln.Close()

	serverDone := make(chan error, 1)

	go func() {
		buf := make([]byte, MAX_MSS_SIZE)

		// Receive INDUCTION request.
		n, addr, err := ln.ReadFrom(buf)
		if err != nil {
			serverDone <- err
			return
		}
		p, err := packet.NewPacketFromData(addr, buf[:n])
		if err != nil {
			serverDone <- err
			return
		}
		recvcif := &packet.CIFHandshake{}
		if err = p.UnmarshalCIF(recvcif); err != nil {
			serverDone <- err
			return
		}
		callerSocketId := recvcif.SRTSocketId

		p.Header().IsControlPacket = true
		p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
		p.Header().SubType = 0
		p.Header().TypeSpecific = 0
		p.Header().Timestamp = 0
		p.Header().DestinationSocketId = callerSocketId
		inductionResp := &packet.CIFHandshake{
			IsRequest:                   false,
			Version:                     5,
			EncryptionField:             0,
			ExtensionField:              0x4A17,
			InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
			MaxTransmissionUnitSize:     recvcif.MaxTransmissionUnitSize,
			MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
			HandshakeType:               packet.HSTYPE_INDUCTION,
			SRTSocketId:                 9876,
			SynCookie:                   0xdeadbeef,
		}
		inductionResp.PeerIP.FromNetAddr(ln.LocalAddr())
		p.MarshalCIF(inductionResp)
		var outbuf bytes.Buffer
		if err = p.Marshal(&outbuf); err != nil {
			serverDone <- err
			return
		}
		ln.WriteTo(outbuf.Bytes(), p.Header().Addr)

		// Receive CONCLUSION request.
		n, addr, err = ln.ReadFrom(buf)
		if err != nil {
			serverDone <- err
			return
		}
		p, err = packet.NewPacketFromData(addr, buf[:n])
		if err != nil {
			serverDone <- err
			return
		}
		recvcif = &packet.CIFHandshake{}
		if err = p.UnmarshalCIF(recvcif); err != nil {
			serverDone <- err
			return
		}

		// Send CONCLUSION response with DestinationSocketId = 0
		p.Header().IsControlPacket = true
		p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
		p.Header().SubType = 0
		p.Header().TypeSpecific = 0
		p.Header().Timestamp = 0
		p.Header().DestinationSocketId = 0
		conclusionResp := &packet.CIFHandshake{
			IsRequest:                   false,
			Version:                     5,
			EncryptionField:             0,
			ExtensionField:              1,
			InitialPacketSequenceNumber: recvcif.InitialPacketSequenceNumber,
			MaxTransmissionUnitSize:     recvcif.MaxTransmissionUnitSize,
			MaxFlowWindowSize:           recvcif.MaxFlowWindowSize,
			HandshakeType:               packet.HSTYPE_CONCLUSION,
			SRTSocketId:                 9876,
			SynCookie:                   0,
			HasHS:                       true,
			SRTHS: &packet.CIFHandshakeExtension{
				SRTVersion: SRT_VERSION,
				SRTFlags: packet.CIFHandshakeExtensionFlags{
					TSBPDSND:    true,
					TSBPDRCV:    true,
					CRYPT:       true,
					TLPKTDROP:   true,
					PERIODICNAK: true,
					REXMITFLG:   true,
				},
				RecvTSBPDDelay: uint16(DefaultConfig().ReceiverLatency.Milliseconds()),
				SendTSBPDDelay: uint16(DefaultConfig().PeerLatency.Milliseconds()),
			},
		}
		conclusionResp.PeerIP.FromNetAddr(ln.LocalAddr())
		p.MarshalCIF(conclusionResp)
		outbuf.Reset()
		if err = p.Marshal(&outbuf); err != nil {
			serverDone <- err
			return
		}
		ln.WriteTo(outbuf.Bytes(), p.Header().Addr)
		serverDone <- nil
	}()

	cfg := DefaultConfig()
	cfg.ConnectionTimeout = 3 * time.Second
	conn, err := Dial("srt", "127.0.0.1:6003", cfg)
	require.NoError(t, err)
	conn.Close()

	require.NoError(t, <-serverDone)
}

func TestDialV5MissingExtension(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		// read induction request
		buf := make([]byte, MAX_MSS_SIZE)
		n, addr, err := ln.ReadFrom(buf)
		require.NoError(t, err)
		p, err := packet.NewPacketFromData(addr, buf[:n])
		require.NoError(t, err)
		recvcif := &packet.CIFHandshake{}
		err = p.UnmarshalCIF(recvcif)
		require.NoError(t, err)
		require.Equal(t, packet.HSTYPE_INDUCTION, recvcif.HandshakeType)

		// write induction response
		p.Header().IsControlPacket = true
		p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
		p.Header().SubType = 0
		p.Header().TypeSpecific = 0
		p.Header().Timestamp = 0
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
		sendcif.PeerIP.FromNetAddr(ln.LocalAddr())
		p.MarshalCIF(sendcif)
		var outbuf bytes.Buffer
		err = p.Marshal(&outbuf)
		require.NoError(t, err)
		ln.WriteTo(outbuf.Bytes(), p.Header().Addr)

		// read conclusion request
		n, addr, err = ln.ReadFrom(buf)
		require.NoError(t, err)
		p, err = packet.NewPacketFromData(addr, buf[:n])
		require.NoError(t, err)
		recvcif = &packet.CIFHandshake{}
		err = p.UnmarshalCIF(recvcif)
		require.NoError(t, err)
		require.Equal(t, packet.HSTYPE_CONCLUSION, recvcif.HandshakeType)

		// write invalid conclusion response
		p.Header().IsControlPacket = true
		p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
		p.Header().SubType = 0
		p.Header().TypeSpecific = 0
		p.Header().Timestamp = 0
		p.Header().DestinationSocketId = recvcif.SRTSocketId
		sendcif = recvcif
		sendcif.IsRequest = false
		sendcif.SRTSocketId = 9876
		sendcif.SynCookie = 0
		sendcif.PeerIP.FromNetAddr(ln.LocalAddr())
		sendcif.HasHS = false
		p.MarshalCIF(sendcif)
		outbuf.Reset()
		err = p.Marshal(&outbuf)
		require.NoError(t, err)
		ln.WriteTo(outbuf.Bytes(), p.Header().Addr)
	}()

	_, err = Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.EqualError(t, err, "missing handshake extension")
}

// answerHandshake answers the dialer's handshake requests on ln like gosrt's
// listener does: an HSv5 induction response, then an echo of the conclusion
// request. tweak may change each answer and return packets to send before it.
func answerHandshake(t *testing.T, ln net.PacketConn, tweak func(*packet.CIFHandshake) []*packet.CIFHandshake) {
	buf := make([]byte, MAX_MSS_SIZE)
	for {
		n, addr, err := ln.ReadFrom(buf)
		if err != nil {
			return // the test closed ln
		}
		p, err := packet.NewPacketFromData(addr, buf[:n])
		if err != nil || !p.Header().IsControlPacket || p.Header().ControlType != packet.CTRLTYPE_HANDSHAKE {
			continue // e.g. the dialer's shutdown
		}
		cif := &packet.CIFHandshake{}
		if err := p.UnmarshalCIF(cif); err != nil {
			t.Error(err)
			return
		}
		p.Header().DestinationSocketId = cif.SRTSocketId
		cif.IsRequest = false
		if cif.HandshakeType == packet.HSTYPE_INDUCTION {
			cif.Version, cif.ExtensionField, cif.SynCookie = 5, 0x4A17, 1234
		} else {
			cif.SRTSocketId = 9876
		}
		for _, answer := range append(tweak(cif), cif) {
			p.MarshalCIF(answer)
			var out bytes.Buffer
			if err := p.Marshal(&out); err != nil {
				t.Error(err)
				return
			}
			if _, err := ln.WriteTo(out.Bytes(), addr); err != nil {
				return // the test closed ln
			}
		}
	}
}

func TestDialHandshakeChecks(t *testing.T) {
	tests := map[string]struct {
		tweak func(*packet.CIFHandshake) []*packet.CIFHandshake
		err   string
	}{
		// An MTU below 44 used to wrap around in the payload size and allocate ~4 GiB.
		// The dialer ignores the MTU of the induction response.
		"mtu 43": {func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			cif.MaxTransmissionUnitSize = 43
			return nil
		}, "effective MSS too small (43 bytes) to fit the minimal payload size (32 bytes)"},
		"mtu 75": {func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			cif.MaxTransmissionUnitSize = MIN_MSS_SIZE - 1
			return nil
		}, "effective MSS too small (75 bytes) to fit the minimal payload size (32 bytes)"},
		// A CONCLUSION instead of the INDUCTION used to skip the crypto setup. Version 0
		// also matches dl.version before the INDUCTION.
		"conclusion first": {func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			cif.HandshakeType, cif.Version = packet.HSTYPE_CONCLUSION, 0
			return nil
		}, "peer responded with an unexpected CONCLUSION (version 0)"},
		"version change": {func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			if cif.HandshakeType == packet.HSTYPE_CONCLUSION {
				cif.Version = 4
			}
			return nil
		}, "peer responded with an unexpected CONCLUSION (version 4)"},
		// A late HSv4 INDUCTION must not replace the version of the conclusion request
		"duplicate induction": {func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			if cif.HandshakeType != packet.HSTYPE_CONCLUSION {
				return nil
			}
			return []*packet.CIFHandshake{{Version: 4, ExtensionField: 2, HandshakeType: packet.HSTYPE_INDUCTION, InitialPacketSequenceNumber: cif.InitialPacketSequenceNumber}}
		}, ""},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
			require.NoError(t, err)
			done := make(chan struct{})
			go func() {
				answerHandshake(t, ln, tc.tweak)
				close(done)
			}()
			defer func() {
				ln.Close()
				<-done
			}()

			conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			conn.Close()
		})
	}
}

func TestDialIgnoresHandshakeAfterResult(t *testing.T) {
	// The listener answers the conclusion request three times. The first answer establishes the connection, the
	// others are ignored, instead of creating more connections and blocking the dialer's reader.
	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		answerHandshake(t, ln, func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			if cif.HandshakeType != packet.HSTYPE_CONCLUSION {
				return nil
			}
			first, second := *cif, *cif
			return []*packet.CIFHandshake{&first, &second}
		})
		close(done)
	}()
	defer func() {
		ln.Close()
		<-done
	}()

	config := DefaultConfig()
	config.Logger = NewLogger([]string{"handshake:recv:error"})

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer conn.Close()

	for range 2 {
		select {
		case l := <-config.Logger.Listen():
			require.Equal(t, "ignored CONCLUSION handshake, the handshake is finished", l.Message)
		case <-time.After(time.Second):
			require.FailNow(t, "a repeated conclusion response hasn't been ignored")
		}
	}
}

func TestDialIgnoresDuplicateInduction(t *testing.T) {
	// The listener answers the conclusion request with a duplicate INDUCTION first. The dialer must not send
	// another conclusion request for it, which would carry a new key, while the connection uses the first one.
	var conclusions atomic.Int32

	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		answerHandshake(t, ln, func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			if cif.HandshakeType != packet.HSTYPE_CONCLUSION {
				return nil
			}
			conclusions.Add(1)
			return []*packet.CIFHandshake{{
				Version:                     5,
				ExtensionField:              0x4A17,
				HandshakeType:               packet.HSTYPE_INDUCTION,
				InitialPacketSequenceNumber: cif.InitialPacketSequenceNumber,
				MaxTransmissionUnitSize:     MAX_MSS_SIZE,
				MaxFlowWindowSize:           8192,
				SynCookie:                   1234,
			}}
		})
		close(done)
	}()
	defer func() {
		ln.Close()
		<-done
	}()

	config := DefaultConfig()
	config.Passphrase = "foobarfoobar"

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer conn.Close()

	require.Equal(t, int32(1), conclusions.Load())
	require.Never(t, func() bool { return conclusions.Load() > 1 }, 200*time.Millisecond, 10*time.Millisecond, "another conclusion request has been sent")
}

func TestDialChecksKeyMaterial(t *testing.T) {
	// The listener echoes the conclusion request, so with a passphrase the response carries the key material of
	// the request. Each tweak changes the key material of the response.
	tests := map[string]struct {
		tweak func(cif *packet.CIFHandshake)
		err   string
	}{
		"echo": {func(cif *packet.CIFHandshake) {}, ""},
		"no key material": {func(cif *packet.CIFHandshake) {
			cif.HasKM, cif.SRTKM = false, nil
		}, "the peer doesn't encrypt"},
		"no passphrase": {func(cif *packet.CIFHandshake) {
			cif.SRTKM = &packet.CIFKeyMaterialExtension{Error: packet.KM_NOSECRET}
		}, "the peer has no passphrase"},
		"different passphrase": {func(cif *packet.CIFHandshake) {
			cif.SRTKM = &packet.CIFKeyMaterialExtension{Error: packet.KM_BADSECRET}
		}, "the peer has a different passphrase"},
		"different key": {func(cif *packet.CIFHandshake) {
			cif.SRTKM.Wrap[0] ^= 0xff
		}, "the peer responded with a different key"},
	}

	for name, tc := range tests {
		for _, enforced := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, enforced %v", name, enforced), func(t *testing.T) {
				ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
				require.NoError(t, err)
				done := make(chan struct{})
				go func() {
					answerHandshake(t, ln, func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
						if cif.HandshakeType == packet.HSTYPE_CONCLUSION {
							tc.tweak(cif)
						}
						return nil
					})
					close(done)
				}()
				defer func() {
					ln.Close()
					<-done
				}()

				config := DefaultConfig()
				config.Passphrase = "foobarfoobar"
				config.EnforcedEncryption = enforced

				conn, err := Dial("srt", "127.0.0.1:6003", config)
				if tc.err != "" && enforced {
					require.ErrorIs(t, err, ErrKeyMaterial)
					require.ErrorContains(t, err, tc.err)
					return
				}

				// Without enforced encryption, the connection is established anyway
				require.NoError(t, err)
				conn.Close()
			})
		}
	}
}
