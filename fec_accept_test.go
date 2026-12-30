package srt

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// As libsrt, a listener doesn't impose its packet filter on a caller that doesn't ask for one, and a
// listener without a filter uses the caller's. A listener without a filter thus serves callers with and
// without FEC.
func TestListenerPacketFilterOnRequest(t *testing.T) {
	for i, listenerFilter := range []string{"", "fec", "fec,cols:10"} {
		t.Run(fmt.Sprintf("listener %q", listenerFilter), func(t *testing.T) {
			address := fmt.Sprintf("127.0.0.1:%d", 6091+i)

			serverConfig := DefaultConfig()
			serverConfig.PacketFilter = listenerFilter

			ln, err := Listen("srt", address, serverConfig)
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

				conn, err := Dial("srt", address, clientConfig)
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
		})
	}
}
