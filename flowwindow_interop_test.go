package srt

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestFlowWindowInteropLibsrtPublisher checks that libsrt respects the flow window that a gosrt receiver announces.
// The receiver holds the packets of 1 s, but its receive buffer has only room for 31 of them, and srt-live-transmit
// sends 200 packets per second. As long as gosrt announces the room in its receive buffer correctly, libsrt holds
// the packets back, and none of them is dropped because the receive buffer is full. It's skipped if
// srt-live-transmit is not installed.
func TestFlowWindowInteropLibsrtPublisher(t *testing.T) {
	slt := requireSrtLiveTransmit(t)

	const n = 600

	config := DefaultConfig()
	config.Latency = time.Second
	config.ReceiverBufferSize = 32 * (config.MSS - UDP_HEADER_SIZE)

	ln, err := Listen("srt", "127.0.0.1:6321", config)
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan Conn, 1)
	lastSeen := make(chan struct{})
	received := 0
	var stats Statistics
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()

		conn, _, err := ln.Accept(func(req ConnRequest) ConnType { return PUBLISH })
		if err != nil {
			return
		}
		defer conn.Close()

		accepted <- conn

		// Reads until the listener is closed
		buf := make([]byte, 2048)
		for {
			m, err := conn.Read(buf)
			if err != nil {
				conn.Stats(&stats)
				return
			}
			received++

			if isLastChunk(buf[:m], n) {
				close(lastSeen)
			}
		}
	}()

	cmd := exec.Command(slt, "-q", fmt.Sprintf("-chunk:%d", interopChunkSize), "file://con", "srt://127.0.0.1:6321?latency=1000")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	defer cmd.Process.Kill()

	var conn Conn
	select {
	case conn = <-accepted:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "srt-live-transmit didn't connect")
	}

	// srt-live-transmit drops what it reads before its side of the connection is established, see fec_interop_test.go
	c := conn.(*srtConn)
	require.True(t, waitUntil(5*time.Second, func() bool {
		c.statisticsLock.RLock()
		defer c.statisticsLock.RUnlock()

		return c.statistics.pktRecvACKACK > 0
	}), "srt-live-transmit didn't confirm the connection")

	for i := 0; i < n; i++ {
		_, err := stdin.Write(interopChunk(i))
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond)
	}

	// libsrt may drop packets that it held back for too long, so the last chunk may not arrive
	select {
	case <-lastSeen:
	case <-time.After(5 * time.Second):
	}

	stdin.Close()
	cmd.Process.Signal(os.Interrupt)
	cmd.Wait()

	// End the reader
	ln.Close()
	wg.Wait()

	t.Logf("received %d/%d, dropped %d, buffer full %d", received, n, stats.Accumulated.PktRecvDrop, stats.Accumulated.PktRecvBufferFull)
	t.Logf("srt-live-transmit: %s", stderr.String())

	require.Zero(t, stats.Accumulated.PktRecvBufferFull, "libsrt didn't respect the flow window")
	require.NotZero(t, received)
}
