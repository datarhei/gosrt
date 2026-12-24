package srt

import (
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestFECPayloadSize(t *testing.T) {
	tests := []struct {
		name        string
		payloadSize uint32
		alignment   uint32
		lengths     []int
		reduced     bool
	}{
		// The FEC packet (1316 + 4 bytes) fits into the MSS, the payload size isn't reduced, as in libsrt
		{"fits", 1316, 0, []int{1316, 684}, false},
		// The FEC packet (1456 + 4 bytes) wouldn't fit, the payload size is reduced
		{"reduced", 1456, 0, []int{1452, 548}, true},
		// Whole MPEG-TS packets
		{"aligned", 1316, 188, []int{1316, 564}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config := DefaultConfig()
				config.PacketFilter = "fec,cols:10,rows:1"
				config.PayloadSize = tc.payloadSize
				config.WriteAlignment = tc.alignment
				config.Logger = NewLogger([]string{"connection:filter"})

				client, server, _ := newMemPair(t, config)
				packets := packetReader(server)

				_, err := client.Write(streamData(0, 2000))
				require.NoError(t, err)

				payloads := collectPackets(packets)
				require.Equal(t, tc.lengths, lengths(payloads))

				reduced := false
				for _, message := range collectLogs(config.Logger) {
					if message == "connection:filter: due to the 4 bytes of the FEC header, the payload size is reduced from 1456 to 1452 bytes" {
						reduced = true
					}
				}
				require.Equal(t, tc.reduced, reduced)
			})
		})
	}
}
