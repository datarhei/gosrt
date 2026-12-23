package srt

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// streamData returns n bytes of a recognizable stream, starting at offset.
func streamData(offset, n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte((offset + i) % 251)
	}

	return data
}

// packetReader reads the payloads of the packets that arrive at conn.
func packetReader(conn *srtConn) <-chan []byte {
	packets := make(chan []byte, 1024)
	go func() {
		for {
			p, err := conn.ReadPacket()
			if err != nil {
				close(packets)
				return
			}

			packets <- append([]byte(nil), p.Data()...)
			p.Decommission()
		}
	}()

	return packets
}

// collectPackets returns the payloads that arrive until there are no more within a second (of the bubble's time).
func collectPackets(packets <-chan []byte) [][]byte {
	payloads := [][]byte{}
	for {
		select {
		case data, ok := <-packets:
			if !ok {
				return payloads
			}
			payloads = append(payloads, data)
		case <-time.After(time.Second):
			return payloads
		}
	}
}

func lengths(payloads [][]byte) []int {
	l := []int{}
	for _, p := range payloads {
		l = append(l, len(p))
	}

	return l
}

func join(payloads [][]byte) []byte {
	data := []byte{}
	for _, p := range payloads {
		data = append(data, p...)
	}

	return data
}

func TestWriteWithoutAlignment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, _ := newMemPair(t, DefaultConfig())
		packets := packetReader(server)

		// The data is split into packets of the payload size (1456 bytes by default), the rest is sent in a
		// shorter packet
		n, err := client.Write(streamData(0, 2000))
		require.NoError(t, err)
		require.Equal(t, 2000, n)

		payloads := collectPackets(packets)
		require.Equal(t, []int{1456, 544}, lengths(payloads))
		require.Equal(t, streamData(0, 2000), join(payloads))
	})
}

func TestWriteAlignment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.WriteAlignment = 188

		client, server, _ := newMemPair(t, config)
		packets := packetReader(server)

		// 3876 bytes, of which 20 MPEG-TS packets (3760 bytes) are sent, and 116 bytes are kept
		offset := 0
		for _, size := range []int{1000, 500, 2000, 300, 76} {
			n, err := client.Write(streamData(offset, size))
			require.NoError(t, err)
			require.Equal(t, size, n)
			offset += size
		}

		// 1000: 940 sent, 60 kept. 60+500: 376 sent, 184 kept. 184+2000: 1316 (the payload size of 1456 bytes
		// rounded down to 7 MPEG-TS packets) and 752 sent, 116 kept. 116+300: 376 sent, 40 kept. 40+76: 116 kept.
		payloads := collectPackets(packets)
		require.Equal(t, []int{940, 376, 1316, 752, 376}, lengths(payloads))
		require.Equal(t, streamData(0, 3760), join(payloads))

		// The rest is sent with the next Write
		n, err := client.Write(streamData(offset, 72))
		require.NoError(t, err)
		require.Equal(t, 72, n)

		payloads = collectPackets(packets)
		require.Equal(t, []int{188}, lengths(payloads))
		require.Equal(t, streamData(3760, 188), join(payloads))
	})
}

func TestWriteAlignmentDiscardsRestOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := DefaultConfig()
		config.WriteAlignment = 188
		config.Logger = NewLogger([]string{"connection:close"})

		client, _, _ := newMemPair(t, config)

		n, err := client.Write(streamData(0, 100))
		require.NoError(t, err)
		require.Equal(t, 100, n)

		client.Close()

		require.Contains(t, collectLogs(config.Logger), "connection:close: discarded 100 bytes that Write kept for alignment")
	})
}

func TestValidateWriteAlignment(t *testing.T) {
	config := DefaultConfig()
	config.WriteAlignment = 1457
	require.ErrorContains(t, config.Validate(), "WriteAlignment must not be larger than PayloadSize (1456 bytes)")

	config.WriteAlignment = 1456
	require.NoError(t, config.Validate())
}

func TestWriteConcurrently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, _ := newMemPair(t, DefaultConfig())
		packets := packetReader(server)

		// As for a net.Conn, Write may be called concurrently, and each Write is sent as a whole
		wg := sync.WaitGroup{}
		for w := range 2 {
			wg.Go(func() {
				for range 50 {
					_, err := client.Write(streamData(w*1000, 100))
					require.NoError(t, err)
				}
			})
		}
		wg.Wait()

		payloads := collectPackets(packets)
		require.Len(t, payloads, 100)
		for _, p := range payloads {
			require.Contains(t, [][]byte{streamData(0, 100), streamData(1000, 100)}, p)
		}
	})
}
