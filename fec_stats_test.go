package srt

import (
	"testing"
	"testing/synctest"

	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// The statistics count the packets of the packet filter (FEC) as libsrt: its control packets are counted in
// PktSent and PktRecv (packData and processData), the packets it rebuilt only in PktRecvFilterSupply.
func TestFECStatistics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.PacketFilter = "fec,cols:10,rows:1"

		client, server, link := newMemPair(t, config)
		packets := packetReader(server)

		// The 5th data packet is lost, and so are its retransmissions: only the filter can rebuild it
		link.Drop(func(p packet.Packet) bool {
			header := p.Header()
			return !header.IsControlPacket && header.MessageNumber != 0 && header.PacketSequenceNumber.Val() == 1004
		})

		for i := range 20 {
			_, err := client.Write(streamData(i*100, 100))
			require.NoError(t, err)
		}

		require.Len(t, collectPackets(packets), 20)

		var sent, recv Statistics
		client.Stats(&sent)
		server.Stats(&recv)

		headerSize := client.statistics.headerSize
		fecSize := 100 + 4 + headerSize // The FEC packets carry 4 bytes of extra header

		// 20 data packets, their retransmissions, and 2 FEC packets (one per row of 10)
		require.Equal(t, uint64(2), sent.Accumulated.PktSentFilterExtra)
		require.Equal(t, sent.Accumulated.PktSentUnique+sent.Accumulated.PktRetrans+2, sent.Accumulated.PktSent)
		require.Equal(t, sent.Accumulated.ByteSentUnique+sent.Accumulated.ByteRetrans+2*fecSize, sent.Accumulated.ByteSent)

		// 19 data packets and 2 FEC packets from the network, 1 rebuilt packet
		require.Equal(t, uint64(2), recv.Accumulated.PktRecvFilterExtra)
		require.Equal(t, uint64(1), recv.Accumulated.PktRecvFilterSupply)
		require.Equal(t, uint64(0), recv.Accumulated.PktRecvRetrans)
		require.Equal(t, uint64(19+2), recv.Accumulated.PktRecv)
		require.Equal(t, 19*(100+headerSize)+2*fecSize, recv.Accumulated.ByteRecv)
		require.Equal(t, uint64(20), recv.Accumulated.PktRecvUnique)
	})
}
