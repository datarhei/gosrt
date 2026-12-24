package srt

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUDPHeaderSize(t *testing.T) {
	require.Equal(t, uint32(28), udpHeaderSize(&net.UDPAddr{IP: net.ParseIP("127.0.0.1")}))
	require.Equal(t, uint32(48), udpHeaderSize(&net.UDPAddr{IP: net.ParseIP("::1")}))

	// An IPv4-mapped IPv6 address is IPv4 on the wire, as in libsrt
	require.Equal(t, uint32(28), udpHeaderSize(&net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1")}))

	require.Equal(t, uint32(28), udpHeaderSize(nil))

	require.Equal(t, uint32(76), minMSSSize(&net.UDPAddr{IP: net.ParseIP("127.0.0.1")}))
	require.Equal(t, uint32(96), minMSSSize(&net.UDPAddr{IP: net.ParseIP("::1")}))

	require.Equal(t, uint32(1456), maxPayloadSize(1500, &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}))
	require.Equal(t, uint32(1436), maxPayloadSize(1500, &net.UDPAddr{IP: net.ParseIP("::1")}))
}

func TestValidatePayloadSizeMessage(t *testing.T) {
	config := DefaultConfig()
	config.MSS = 1400
	require.ErrorContains(t, config.Validate(), "PayloadSize must not be larger than 1356 (MSS - 44)")
}

// requireIPv6 skips the test if there's no IPv6 loopback.
func requireIPv6(t *testing.T) {
	t.Helper()

	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("no IPv6 loopback: %s", err)
	}
	conn.Close()
}

// packetLengths writes 2000 bytes from one connection to the other and returns the lengths of the packets that arrive.
func packetLengths(t *testing.T, from, to Conn) []int {
	t.Helper()

	_, err := from.Write(make([]byte, 2000))
	require.NoError(t, err)

	lengths := []int{}
	total := 0
	for total < 2000 {
		to.SetReadDeadline(time.Now().Add(2 * time.Second))
		p, err := to.ReadPacket()
		require.NoError(t, err)

		lengths = append(lengths, len(p.Data()))
		total += len(p.Data())
		p.Decommission()
	}

	return lengths
}

// payloadLengths connects a caller to a listener on address and returns the lengths of the packets of a Write of
// 2000 bytes in each direction.
func payloadLengths(t *testing.T, address string) ([]int, []int, []string) {
	t.Helper()

	config := DefaultConfig()
	config.Logger = NewLogger([]string{"dial", "listen"})

	ln, err := Listen("srt", address, config)
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan Conn, 1)
	go func() {
		req, err := ln.Accept2()
		if err != nil {
			return
		}

		conn, err := req.Accept()
		if err != nil {
			return
		}

		accepted <- conn
	}()

	caller, err := Dial("srt", ln.Addr().String(), config)
	require.NoError(t, err)
	defer caller.Close()

	var listener Conn
	select {
	case listener = <-accepted:
		defer listener.Close()
	case <-time.After(2 * time.Second):
		require.FailNow(t, "the connection hasn't been accepted")
	}

	toListener := packetLengths(t, caller, listener)
	toCaller := packetLengths(t, listener, caller)

	return toListener, toCaller, collectLogs(config.Logger)
}

func TestIPv6PayloadSize(t *testing.T) {
	requireIPv6(t)

	// As in libsrt, the payload size is reduced by the 20 bytes the IPv6 header is larger, in both directions
	toListener, toCaller, logs := payloadLengths(t, "[::1]:6003")
	require.Equal(t, []int{1436, 564}, toListener)
	require.Equal(t, []int{1436, 564}, toCaller)
	require.Contains(t, logs, "dial: the payload size is reduced from 1456 to 1436 bytes to fit into the MSS of 1500 bytes")
	require.Contains(t, logs, "listen: the payload size is reduced from 1456 to 1436 bytes to fit into the MSS of 1500 bytes")
}

func TestIPv4PayloadSize(t *testing.T) {
	toListener, toCaller, logs := payloadLengths(t, "127.0.0.1:6003")
	require.Equal(t, []int{1456, 544}, toListener)
	require.Equal(t, []int{1456, 544}, toCaller)
	require.NotContains(t, logs, "dial: the payload size is reduced from 1456 to 1436 bytes to fit into the MSS of 1500 bytes")
}

func TestIPv6MinimumMSS(t *testing.T) {
	requireIPv6(t)

	// An MSS of 80 bytes leaves room for the minimal payload of 32 bytes with IPv4, but not with IPv6, as in libsrt
	dial := func(address string) error {
		ln, err := Listen("srt", address, DefaultConfig())
		require.NoError(t, err)
		defer ln.Close()

		go func() {
			req, err := ln.Accept2()
			if err == nil {
				req.Accept()
			}
		}()

		config := DefaultConfig()
		config.MSS = 80
		config.PayloadSize = 32
		config.ConnectionTimeout = time.Second

		conn, err := Dial("srt", ln.Addr().String(), config)
		if err == nil {
			conn.Close()
		}

		return err
	}

	require.NoError(t, dial("127.0.0.1:6003"))
	require.ErrorContains(t, dial("[::1]:6003"), "connection rejected")
}
