package srt

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func TestCloseReasonLocalAndPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, _ := newMemPair(t, DefaultConfig())

		require.NoError(t, client.CloseReason())
		require.NoError(t, server.CloseReason())

		client.Close()
		synctest.Wait()

		require.ErrorIs(t, client.CloseReason(), ErrClosed)
		require.ErrorIs(t, server.CloseReason(), ErrPeerShutdown)

		// Read still returns io.EOF, whatever the reason
		_, err := server.Read(make([]byte, 1316))
		require.Equal(t, io.EOF, err)

		// Only the first reason counts
		server.Close()
		require.ErrorIs(t, server.CloseReason(), ErrPeerShutdown)
	})
}

func TestCloseReasonPeerIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.PeerIdleTimeout = 2 * time.Second

		client, server, link := newMemPair(t, config)
		link.Cut()

		time.Sleep(3 * time.Second)
		synctest.Wait()

		require.ErrorIs(t, client.CloseReason(), ErrPeerIdleTimeout)
		require.ErrorIs(t, server.CloseReason(), ErrPeerIdleTimeout)
	})
}

func TestCloseReasonSequenceDiscrepancy(t *testing.T) {
	b := newBufferTestConn(t, DefaultConfig())

	// Doesn't fit into the default buffer of 8192 packets, which is empty
	b.push(DEFAULT_RCVBUF_PACKETS - 1)

	select {
	case <-b.shutdown:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "connection hasn't been closed")
	}

	require.ErrorIs(t, b.c.CloseReason(), ErrSequenceDiscrepancy)
}

// newHSv4TestConn returns an encrypted HSv4 connection as a caller, as it is after the handshake.
func newHSv4TestConn(t *testing.T) *srtConn {
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:6000")

	cr, err := crypto.New(16)
	require.NoError(t, err)

	c := newSRTConn(srtConnConfig{
		version:                     4,
		isCaller:                    true,
		localAddr:                   addr,
		remoteAddr:                  addr,
		config:                      DefaultConfig(),
		start:                       time.Now(),
		socketId:                    1,
		peerSocketId:                2,
		tsbpdDelay:                  uint64((120 * time.Millisecond).Microseconds()),
		peerTsbpdDelay:              uint64((120 * time.Millisecond).Microseconds()),
		initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		crypto:                      cr,
		keyBaseEncryption:           packet.EvenKeyEncrypted,
		logger:                      NewLogger(nil),
	})
	t.Cleanup(func() { c.Close() })

	return c
}

func TestCloseReasonKeyMaterial(t *testing.T) {
	c := newHSv4TestConn(t)

	// The peer answers the KM request with an error, because it has a different passphrase
	p := packet.NewPacket(c.remoteAddr)
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_USER
	p.Header().SubType = packet.EXTTYPE_KMRSP

	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], packet.KM_BADSECRET)
	p.SetData(data[:])

	c.handlePacket(p)

	require.ErrorIs(t, c.CloseReason(), ErrKeyMaterial)
	require.ErrorContains(t, c.CloseReason(), "different passphrase")
}

func TestCloseReasonHandshake(t *testing.T) {
	c := newHSv4TestConn(t)

	// The peer requests an SRT version that HSv4 doesn't support
	cif := &packet.CIFHandshakeExtension{
		SRTVersion: 0x010100,
	}

	p := packet.NewPacket(c.remoteAddr)
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_USER
	p.Header().SubType = packet.EXTTYPE_HSREQ

	var data bytes.Buffer
	require.NoError(t, cif.Marshal(&data))
	p.SetData(data.Bytes())

	c.handlePacket(p)

	require.ErrorIs(t, c.CloseReason(), ErrHandshake)
	require.ErrorContains(t, c.CloseReason(), "unsupported version")
}

func TestCloseReasonDialer(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan Conn, 1)
	go func() {
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return SUBSCRIBE })
		if err == nil {
			accepted <- conn
		}
	}()

	conn, err := Dial("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	defer conn.Close()

	var server Conn
	select {
	case server = <-accepted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "connection hasn't been accepted")
	}

	require.NoError(t, conn.CloseReason())

	server.Close()
	require.ErrorIs(t, server.CloseReason(), ErrClosed)

	require.Eventually(t, func() bool {
		return conn.CloseReason() != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.ErrorIs(t, conn.CloseReason(), ErrPeerShutdown)
}
