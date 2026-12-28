package srt

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func TestSendDropRequestToPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.Logger = NewLogger([]string{"control:send:DROPREQ:cif", "control:recv:DROPREQ:cif"})

		client, server, _ := newMemPair(t, config)
		packets := packetReader(server)

		for i := range 5 {
			_, err := client.Write(streamData(i*100, 100))
			require.NoError(t, err)
		}

		// The packets arrive and are acknowledged
		require.Len(t, collectPackets(packets), 5)

		// A late NAK for a packet that the sender doesn't have anymore, e.g. after reordering
		nak := packet.NewPacket(client.remoteAddr)
		nak.Header().IsControlPacket = true
		nak.Header().ControlType = packet.CTRLTYPE_NAK
		nak.MarshalCIF(&packet.CIFNAK{LostPacketSequenceNumber: []circular.Number{
			circular.New(1001, packet.MAX_SEQUENCENUMBER),
			circular.New(1001, packet.MAX_SEQUENCENUMBER),
		}})

		client.handlePacket(nak)
		time.Sleep(100 * time.Millisecond)

		// The sender answers with a drop request, which the receiver gets
		logs := collectLogs(config.Logger)
		require.Len(t, logs, 2)
		require.Contains(t, logs[0], "control:send:DROPREQ:cif")
		require.Contains(t, logs[0], "range: 1001 to 1001")
		require.Contains(t, logs[1], "control:recv:DROPREQ:cif")
		require.Contains(t, logs[1], "range: 1001 to 1001")
	})
}

func TestSendDropRequestInvalidRange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.Logger = NewLogger([]string{"control:send:DROPREQ:error", "control:recv:DROPREQ:dump"})

		client, _, _ := newMemPair(t, config)

		// A reversed range can't be marshaled, nothing is sent
		client.sendDropRequest(circular.New(1005, packet.MAX_SEQUENCENUMBER), circular.New(1001, packet.MAX_SEQUENCENUMBER))
		time.Sleep(100 * time.Millisecond)

		logs := collectLogs(config.Logger)
		require.Len(t, logs, 1)
		require.Contains(t, logs[0], "control:send:DROPREQ:error: invalid DROPREQ")
	})
}
