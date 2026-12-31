package srt

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// hsv4Sent records the HSv4 extension responses that a connection sends. They are parsed right away, because the
// packet is reused after sending.
type hsv4Sent struct {
	lock  sync.Mutex
	hsrsp []*packet.CIFHandshakeExtension
	kmrsp []*packet.CIFKeyMaterialExtension
}

func (s *hsv4Sent) onSend(t *testing.T) func(p packet.Packet) {
	return func(p packet.Packet) {
		if !p.Header().IsControlPacket || p.Header().ControlType != packet.CTRLTYPE_USER {
			return
		}

		s.lock.Lock()
		defer s.lock.Unlock()

		switch p.Header().SubType {
		case packet.EXTTYPE_HSRSP:
			cif := &packet.CIFHandshakeExtension{}
			require.NoError(t, p.UnmarshalCIF(cif))
			s.hsrsp = append(s.hsrsp, cif)
		case packet.EXTTYPE_KMRSP:
			cif := &packet.CIFKeyMaterialExtension{}
			require.NoError(t, p.UnmarshalCIF(cif))
			s.kmrsp = append(s.kmrsp, cif)
		}
	}
}

// hsv4Request returns a valid HSREQ of a sender, as libsrt before v1.3 sends it.
func hsv4Request() *packet.CIFHandshakeExtension {
	return &packet.CIFHandshakeExtension{
		SRTVersion: 0x010203,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDSND:  true,
			CRYPT:     true,
			TLPKTDROP: true,
			REXMITFLG: true,
		},
		SendTSBPDDelay: 500,
	}
}

func invalidPackets(c *srtConn) uint64 {
	c.statisticsLock.RLock()
	defer c.statisticsLock.RUnlock()

	return c.statistics.pktRecvInvalid
}

func TestHSv4HSRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := &hsv4Sent{}
		c := newHSv4ConnWith(t, hsv4Config(true), false, nil, sent.onSend(t))

		c.handlePacket(hsv4Response(t, packet.EXTTYPE_HSREQ, hsv4Request()))
		synctest.Wait()
		require.NoError(t, c.CloseReason())

		// The response confirms the larger latency, with the flags of a receiver
		sent.lock.Lock()
		defer sent.lock.Unlock()
		require.Len(t, sent.hsrsp, 1)

		response := sent.hsrsp[0]
		require.Equal(t, uint16(500), response.SendTSBPDDelay)
		require.Equal(t, uint16(0), response.RecvTSBPDDelay)
		require.False(t, response.SRTFlags.TSBPDSND)
		require.True(t, response.SRTFlags.TSBPDRCV)
		require.True(t, response.SRTFlags.PERIODICNAK)

		c.statisticsLock.RLock()
		require.Equal(t, uint64(500_000), c.tsbpdDelay)
		c.statisticsLock.RUnlock()
	})
}

func TestHSv4HSRequestKeepsLargerLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := &hsv4Sent{}
		c := newHSv4ConnWith(t, hsv4Config(true), false, nil, sent.onSend(t))

		// The own latency (120 ms) is larger than the one of the sender
		request := hsv4Request()
		request.SendTSBPDDelay = 50

		c.handlePacket(hsv4Response(t, packet.EXTTYPE_HSREQ, request))
		synctest.Wait()

		sent.lock.Lock()
		defer sent.lock.Unlock()
		require.Len(t, sent.hsrsp, 1)
		require.Equal(t, uint16(120), sent.hsrsp[0].SendTSBPDDelay)
	})
}

// hsv4ExtensionCases are the HSREQ and HSRSP that close an HSv4 connection. Each case changes a valid extension.
var hsv4ExtensionCases = []struct {
	name   string
	filter string
	modify func(cif *packet.CIFHandshakeExtension)
	err    string
}{
	{"too old version", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTVersion = 0x010100 }, "unsupported version: 0x00010100"},
	{"HSv5 version", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTVersion = 0x010300 }, "unsupported version: 0x00010300"},
	{"no TLPKTDROP", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.TLPKTDROP = false }, "TLPKTDROP flag must be set"},
	{"no CRYPT", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.CRYPT = false }, "CRYPT flag must be set"},
	{"no REXMITFLG", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.REXMITFLG = false }, "REXMITFLG flag must be set"},
	{"STREAM", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.STREAM = true }, "STREAM flag is set"},
	{"unexpected packet filter", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.PACKET_FILTER = true }, "Peer set PACKET_FILTER but local does not support it"},
	{"missing packet filter", "fec,cols:10", func(cif *packet.CIFHandshakeExtension) {}, "Local requires PACKET_FILTER but peer did not set it"},
}

func TestHSv4HSRequestChecks(t *testing.T) {
	cases := append([]struct {
		name   string
		filter string
		modify func(cif *packet.CIFHandshakeExtension)
		err    string
	}{
		{"no TSBPDSND", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.TSBPDSND = false }, "TSBPDSND flag must be set"},
	}, hsv4ExtensionCases...)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config := hsv4Config(true)
				config.PacketFilter = tc.filter
				config.Logger = NewLogger([]string{"control:recv:HSReq:error", "control:recv:HSRes:error"})

				sent := &hsv4Sent{}
				c := newHSv4ConnWith(t, config, false, nil, sent.onSend(t))

				request := hsv4Request()
				tc.modify(request)

				c.handlePacket(hsv4Response(t, packet.EXTTYPE_HSREQ, request))
				synctest.Wait()

				require.ErrorIs(t, c.CloseReason(), ErrHandshake)
				require.ErrorContains(t, c.CloseReason(), tc.err)
				require.Equal(t, []string{"control:recv:HSReq:error: " + tc.err}, collectLogs(config.Logger))

				sent.lock.Lock()
				defer sent.lock.Unlock()
				require.Empty(t, sent.hsrsp)
			})
		})
	}
}

func TestHSv4HSResponseChecks(t *testing.T) {
	cases := append([]struct {
		name   string
		filter string
		modify func(cif *packet.CIFHandshakeExtension)
		err    string
	}{
		{"no TSBPDRCV", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.TSBPDRCV = false }, "TSBPDRCV flag must be set"},
		{"no PERIODICNAK", "", func(cif *packet.CIFHandshakeExtension) { cif.SRTFlags.PERIODICNAK = false }, "PERIODICNAK flag must be set"},
	}, hsv4ExtensionCases...)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config := hsv4Config(true)
				config.PacketFilter = tc.filter
				config.Logger = NewLogger([]string{"control:recv:HSReq:error", "control:recv:HSRes:error"})

				c := newHSv4Conn(t, config, true, nil)

				response := &packet.CIFHandshakeExtension{}
				require.NoError(t, response.Unmarshal(hsv4HSResponse(t).Data()))
				tc.modify(response)

				c.handlePacket(hsv4Response(t, packet.EXTTYPE_HSRSP, response))
				synctest.Wait()

				require.ErrorIs(t, c.CloseReason(), ErrHandshake)
				require.ErrorContains(t, c.CloseReason(), tc.err)
				require.Equal(t, []string{"control:recv:HSRes:error: " + tc.err}, collectLogs(config.Logger))
			})
		})
	}
}

func TestHSv4InvalidExtensions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newHSv4ConnWith(t, hsv4Config(true), false, nil, func(p packet.Packet) {})

		// Extensions that can't be parsed are counted as invalid and ignored
		for _, subType := range []packet.CtrlSubType{packet.EXTTYPE_HSREQ, packet.EXTTYPE_HSRSP, packet.EXTTYPE_KMREQ, packet.EXTTYPE_KMRSP} {
			p := packet.NewPacket(nil)
			p.Header().IsControlPacket = true
			p.Header().ControlType = packet.CTRLTYPE_USER
			p.Header().SubType = subType
			p.SetData([]byte{1, 2, 3})

			c.handlePacket(p)
		}
		synctest.Wait()

		require.Equal(t, uint64(4), invalidPackets(c))
		require.NoError(t, c.CloseReason())
	})
}

func TestHSv5IgnoresHSv4Extensions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, server, _ := newMemPair(t, DefaultConfig())

		// The handshake extension of an HSv5 connection is part of the handshake, HSv4 messages are ignored
		server.handlePacket(hsv4Response(t, packet.EXTTYPE_HSREQ, hsv4Request()))
		server.handlePacket(hsv4HSResponse(t))
		synctest.Wait()

		require.NoError(t, server.CloseReason())
		require.Zero(t, invalidPackets(server))
	})
}

func TestHSv4InitialKeyMaterial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The key of the caller
		caller, err := crypto.New(24)
		require.NoError(t, err)

		km := &packet.CIFKeyMaterialExtension{}
		require.NoError(t, caller.MarshalKM(km, "foobarfoobar", packet.EvenKeyEncrypted))

		// An HSv4 listener gets the key with a KMREQ after the handshake
		sent := &hsv4Sent{}
		c := newHSv4ConnWith(t, hsv4Config(true), false, nil, sent.onSend(t))

		c.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		synctest.Wait()
		require.NoError(t, c.CloseReason())

		// It confirms the key with a KMRSP
		sent.lock.Lock()
		require.Len(t, sent.kmrsp, 1)
		require.Equal(t, packet.EvenKeyEncrypted, sent.kmrsp[0].KeyBasedEncryption)
		sent.lock.Unlock()

		// and decrypts what the caller encrypts
		data := []byte("Hello World!")
		require.NoError(t, caller.EncryptOrDecryptPayload(data, packet.EvenKeyEncrypted, 42))

		c.cryptoLock.Lock()
		require.Equal(t, packet.EvenKeyEncrypted, c.keyBaseEncryption)
		require.NoError(t, c.recvCrypto.EncryptOrDecryptPayload(data, packet.EvenKeyEncrypted, 42))
		c.cryptoLock.Unlock()

		require.Equal(t, "Hello World!", string(data))

		// The same request again, e.g. because the response got lost, is answered again, as libsrt
		c.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		synctest.Wait()
		require.Equal(t, uint64(0), invalidPackets(c))

		sent.lock.Lock()
		require.Len(t, sent.kmrsp, 2)
		sent.lock.Unlock()
	})
}

func TestKMRequestWithoutEncryption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.Logger = NewLogger([]string{"control:recv:KMReq:error"})

		_, server, _ := newMemPair(t, config)

		cr, err := crypto.New(16)
		require.NoError(t, err)

		km := &packet.CIFKeyMaterialExtension{}
		require.NoError(t, cr.MarshalKM(km, "foobarfoobar", packet.EvenKeyEncrypted))

		// An HSv5 connection without encryption ignores a KMREQ

		server.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		synctest.Wait()

		require.NoError(t, server.CloseReason())
		require.Contains(t, collectLogs(config.Logger), "control:recv:KMReq:error: connection is not encrypted")
	})
}

func TestHSv4DropThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newHSv4Conn(t, hsv4Config(true), true, nil)

		// The receiver confirms a latency of 2 s
		response := &packet.CIFHandshakeExtension{}
		require.NoError(t, response.Unmarshal(hsv4HSResponse(t).Data()))
		response.SendTSBPDDelay = 2000

		c.handlePacket(hsv4Response(t, packet.EXTTYPE_HSRSP, response))
		synctest.Wait()
		require.NoError(t, c.CloseReason())

		// As for HSv5 and in libsrt: the latency plus SendDropDelay (0), at least 1 s, plus 20 ms, in microseconds
		require.Equal(t, uint64(2_000_000+20_000), c.dropThreshold)

		stats := Statistics{}
		c.Stats(&stats)
		require.Equal(t, uint64(2000), stats.Instantaneous.MsSendTsbPdDelay)
	})
}

// An HSv4 caller can't ask for a packet filter, so a listener with one doesn't use it, as libsrt, which negotiates
// it only in the HSv5 handshake. The connection is established without a filter and answers the caller's HSREQ.
func TestListenHSv4WithPacketFilter(t *testing.T) {
	config := DefaultConfig()
	config.PacketFilter = "fec,cols:10"

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan *srtConn, 1)
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return PUBLISH })
		if err != nil {
			return
		}
		accepted <- conn.(*srtConn)
	}()

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	conclusion := conclusionRequest(t, conn)
	conclusion.Version = 4
	conclusion.HasHS = false
	conclusion.SRTHS = nil

	response := sendHandshake(t, conn, conclusion, nil)
	require.NotNil(t, response, "no conclusion response")
	require.Equal(t, packet.HSTYPE_CONCLUSION, response.HandshakeType)
	require.Equal(t, uint32(4), response.Version)

	var server *srtConn
	select {
	case server = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("not accepted")
	}
	defer server.Close()

	require.Empty(t, server.config.PacketFilter)
	require.Nil(t, server.fecRec)
	require.Nil(t, server.fecGen)

	// The HSREQ of the caller is answered with an HSRSP, instead of closing the connection
	p := hsv4Response(t, packet.EXTTYPE_HSREQ, hsv4Request())
	p.Header().DestinationSocketId = response.SRTSocketId

	var buf bytes.Buffer
	require.NoError(t, p.Marshal(&buf))
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	deadline := time.Now().Add(3 * time.Second)
	data := make([]byte, MAX_MSS_SIZE)
	for {
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(data)
		require.NoError(t, err, "no HSRSP")

		p, err := packet.NewPacketFromData(conn.RemoteAddr(), data[:n])
		require.NoError(t, err)

		if !p.Header().IsControlPacket {
			continue
		}

		require.NotEqual(t, packet.CTRLTYPE_SHUTDOWN, p.Header().ControlType, "connection closed: %v", server.CloseReason())

		if p.Header().ControlType == packet.CTRLTYPE_USER && p.Header().SubType == packet.EXTTYPE_HSRSP {
			cif := &packet.CIFHandshakeExtension{}
			require.NoError(t, p.UnmarshalCIF(cif))
			require.False(t, cif.SRTFlags.PACKET_FILTER)
			break
		}
	}

	require.NoError(t, server.CloseReason())
}
