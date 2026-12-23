package srt

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func TestConnAvgBelatedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		client, server, _ := newMemPair(t, cfg)

		_, err := client.Write([]byte("hello"))
		require.NoError(t, err)

		buf := make([]byte, 2048)
		n, err := server.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "hello", string(buf[:n]))

		// The packet has been delivered at its time to play. A copy arrives one second later.
		time.Sleep(time.Second)

		p := packet.NewPacket(client.remoteAddr)
		p.Header().IsControlPacket = false
		p.Header().PacketSequenceNumber = circular.New(1000, packet.MAX_SEQUENCENUMBER)
		p.Header().PacketPositionFlag = packet.SinglePacket
		p.Header().Timestamp = 0
		p.Header().DestinationSocketId = server.socketId
		p.SetData([]byte("hello"))
		server.push(p)

		stats := Statistics{}
		require.Eventually(t, func() bool {
			server.Stats(&stats)
			return stats.Accumulated.PktRecvBelated == 1
		}, time.Second, 10*time.Millisecond)

		// Read returned at the time to play, so the copy is one second late, measured with the connection's clock
		require.InDelta(t, 1000, stats.Instantaneous.PktRecvAvgBelatedTime, 20)
	})
}
