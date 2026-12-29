package srt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A listener with just "fec" gives FEC to a caller that asks for it, and none to one that doesn't.
func TestListenerWithPartialFilterAcceptsFECOnRequest(t *testing.T) {
	serverConfig := DefaultConfig()
	serverConfig.PacketFilter = "fec"

	ln, err := Listen("srt", "127.0.0.1:6091", serverConfig)
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan *srtConn, 2)
	go func() {
		for range 2 {
			conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return PUBLISH })
			if err != nil {
				return
			}
			accepted <- conn.(*srtConn)
		}
	}()

	for _, tc := range []struct {
		filter string
		fec    bool
	}{
		{"", false},
		{"fec,cols:10,rows:1", true},
	} {
		clientConfig := DefaultConfig()
		clientConfig.PacketFilter = tc.filter

		conn, err := Dial("srt", "127.0.0.1:6091", clientConfig)
		require.NoError(t, err, "caller with %q", tc.filter)

		var server *srtConn
		select {
		case server = <-accepted:
		case <-time.After(3 * time.Second):
			t.Fatalf("caller with %q: not accepted", tc.filter)
		}

		require.Equal(t, tc.fec, server.fecRec != nil, "listener side, caller with %q", tc.filter)
		require.Equal(t, tc.fec, conn.(*dialer).conn.fecGen != nil, "caller side, caller with %q", tc.filter)

		conn.Close()
		server.Close()
	}
}
