package srt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These tests check FEC interoperability with libsrt, using srt-live-transmit. They are skipped if srt-live-transmit is not installed.
//
// The lossy proxy delays every packet by 100ms (RTT 200ms) and the latency is 120ms, so lost packets can't be recovered by retransmissions in time. Only FEC can recover them.

const interopChunkSize = 1316

func interopChunk(i int) []byte {
	chunk := make([]byte, interopChunkSize)
	binary.BigEndian.PutUint32(chunk[0:4], uint32(i))
	for j := 8; j < len(chunk); j++ {
		chunk[j] = byte(i*31 + j)
	}
	binary.BigEndian.PutUint32(chunk[4:8], crc32.ChecksumIEEE(chunk[8:]))
	return chunk
}

// isLastChunk returns whether chunk is the last of n chunks.
func isLastChunk(chunk []byte, n int) bool {
	return len(chunk) >= 4 && binary.BigEndian.Uint32(chunk[0:4]) == uint32(n-1)
}

// waitUntil polls cond every 10ms until it's true or the timeout passed. It returns whether cond became true.
func waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}

	return true
}

// interopDrainWait is how long to wait for the sent data to be through after the last chunk has been sent. It's
// a fallback, the data is usually through much earlier.
const interopDrainWait = 2 * time.Second

type interopResult struct {
	received  int
	corrupted int
	missing   []int
}

func checkInteropChunks(chunks [][]byte, sent int) interopResult {
	res := interopResult{}
	seen := map[int]bool{}

	for _, chunk := range chunks {
		if len(chunk) != interopChunkSize || binary.BigEndian.Uint32(chunk[4:8]) != crc32.ChecksumIEEE(chunk[8:]) {
			res.corrupted++
			continue
		}

		i := int(binary.BigEndian.Uint32(chunk[0:4]))
		if !bytes.Equal(chunk, interopChunk(i)) {
			res.corrupted++
			continue
		}

		seen[i] = true
		res.received++
	}

	for i := 0; i < sent; i++ {
		if !seen[i] {
			res.missing = append(res.missing, i)
		}
	}

	return res
}

func requireSrtLiveTransmit(t *testing.T) string {
	path, err := exec.LookPath("srt-live-transmit")
	if err != nil {
		t.Skip("srt-live-transmit not found")
	}
	return path
}

func runLibsrtPublisherToGoSRT(t *testing.T, filter string, dropRate, burst int, proxyPort, listenPort int, n int) interopResult {
	slt := requireSrtLiveTransmit(t)

	proxy := &LossyProxy{
		delay:                100 * time.Millisecond,
		dropRate:             dropRate,
		burst:                burst,
		dropOriginalDataOnly: true,
		// With bursts, the FEC is tested, not reordering: GoSRT sends all the column FEC packets of a matrix at
		// once with the even layout, and a libsrt receiver doesn't use those that are reordered behind the next
		// matrix (see the FEC layout in the README).
		inOrder: burst > 1,
	}
	err := proxy.Start(fmt.Sprintf("127.0.0.1:%d", proxyPort), fmt.Sprintf("127.0.0.1:%d", listenPort))
	require.NoError(t, err)
	defer proxy.Stop()

	config := DefaultConfig()
	config.Latency = 120 * time.Millisecond
	config.PacketFilter = filter

	ln, err := Listen("srt", fmt.Sprintf("127.0.0.1:%d", listenPort), config)
	require.NoError(t, err)
	defer ln.Close()

	var chunks [][]byte
	var wg sync.WaitGroup
	wg.Add(1)

	accepted := make(chan Conn, 1)
	lastSeen := make(chan struct{})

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
				return
			}
			chunks = append(chunks, bytes.Clone(buf[:m]))

			if isLastChunk(buf[:m], n) {
				close(lastSeen)
			}
		}
	}()

	url := fmt.Sprintf("srt://127.0.0.1:%d?latency=120", proxyPort)
	if len(filter) != 0 {
		url += "&packetfilter=" + filter
	}

	cmd := exec.Command(slt, "-q", fmt.Sprintf("-chunk:%d", interopChunkSize), "file://con", url)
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

	// srt-live-transmit drops what it reads before its side of the connection is established, which is a
	// moment after ours. It answers our ACKs with ACKACKs only from then on.
	c := conn.(*srtConn)
	require.True(t, waitUntil(5*time.Second, func() bool {
		c.statisticsLock.RLock()
		defer c.statisticsLock.RUnlock()

		return c.statistics.pktRecvACKACK > 0
	}), "srt-live-transmit didn't confirm the connection")

	for i := 0; i < n; i++ {
		_, err := stdin.Write(interopChunk(i))
		require.NoError(t, err)
		time.Sleep(2 * time.Millisecond)
	}

	// The data is delivered in order, so all of it is through when the last chunk arrived
	select {
	case <-lastSeen:
	case <-time.After(interopDrainWait):
	}

	// srt-live-transmit doesn't exit at the end of its input
	stdin.Close()
	cmd.Process.Signal(os.Interrupt)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-done
	}

	// End the reader
	ln.Close()
	wg.Wait()

	t.Logf("srt-live-transmit: %s", stderr.String())

	return checkInteropChunks(chunks, n)
}

func runGoSRTToLibsrtSubscriber(t *testing.T, filter string, dropRate, burst int, proxyPort, listenPort int, n int) interopResult {
	slt := requireSrtLiveTransmit(t)

	proxy := &LossyProxy{
		delay:                100 * time.Millisecond,
		dropRate:             dropRate,
		burst:                burst,
		dropOriginalDataOnly: true,
		// With bursts, the FEC is tested, not reordering: GoSRT sends all the column FEC packets of a matrix at
		// once with the even layout, and a libsrt receiver doesn't use those that are reordered behind the next
		// matrix (see the FEC layout in the README).
		inOrder: burst > 1,
	}
	err := proxy.Start(fmt.Sprintf("127.0.0.1:%d", proxyPort), fmt.Sprintf("127.0.0.1:%d", listenPort))
	require.NoError(t, err)
	defer proxy.Stop()

	url := fmt.Sprintf("srt://127.0.0.1:%d?mode=listener&latency=120", listenPort)
	if len(filter) != 0 {
		url += "&packetfilter=" + filter
	}

	cmd := exec.Command(slt, "-q", fmt.Sprintf("-chunk:%d", interopChunkSize), url, "file://con")
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		t.Logf("srt-live-transmit: %s", stderr.String())
	}()

	var output bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		io.Copy(&output, stdout)
		close(readDone)
	}()

	config := DefaultConfig()
	config.Latency = 120 * time.Millisecond
	config.PacketFilter = filter

	var conn Conn
	for i := 0; i < 20; i++ {
		conn, err = Dial("srt", fmt.Sprintf("127.0.0.1:%d", proxyPort), config)
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	require.NoError(t, err)

	for i := 0; i < n; i++ {
		_, err := conn.Write(interopChunk(i))
		require.NoError(t, err)
		time.Sleep(2 * time.Millisecond)
	}

	// All the data has arrived when it has been acknowledged: srt-live-transmit acknowledges the packets it
	// received and those it dropped because they were too late. It outputs a packet only after the latency
	// from its arrival, which can't be seen in its output, because that is buffered.
	waitUntil(interopDrainWait, func() bool {
		stats := Statistics{}
		conn.Stats(&stats)
		return stats.Instantaneous.PktSendBuf == 0
	})
	time.Sleep(config.Latency + 100*time.Millisecond)

	conn.Close()

	// Stop it gracefully, such that it flushes its output
	cmd.Process.Signal(os.Interrupt)

	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		cmd.Process.Kill()
		<-readDone
	}

	data := output.Bytes()
	chunks := [][]byte{}
	for len(data) >= interopChunkSize {
		chunks = append(chunks, data[:interopChunkSize])
		data = data[interopChunkSize:]
	}
	if len(data) != 0 {
		chunks = append(chunks, data)
	}

	return checkInteropChunks(chunks, n)
}

func TestFECInteropLibsrtPublisher(t *testing.T) {
	n := 500

	// Without FEC, packets are lost. This proves that the test setup needs FEC.
	res := runLibsrtPublisherToGoSRT(t, "", 15, 1, 6301, 6302, n)
	t.Logf("without FEC: received %d/%d, corrupted %d, missing %d", res.received, n, res.corrupted, len(res.missing))
	require.NotEmpty(t, res.missing, "expected losses without FEC")

	res = runLibsrtPublisherToGoSRT(t, "fec,cols:10", 15, 1, 6303, 6304, n)
	t.Logf("with FEC: received %d/%d, corrupted %d, missing %v", res.received, n, res.corrupted, res.missing)
	require.Equal(t, 0, res.corrupted)
	require.Empty(t, res.missing)
}

func TestFECInteropLibsrtSubscriber(t *testing.T) {
	n := 500

	res := runGoSRTToLibsrtSubscriber(t, "", 15, 1, 6311, 6312, n)
	t.Logf("without FEC: received %d/%d, corrupted %d, missing %d", res.received, n, res.corrupted, len(res.missing))
	require.NotEmpty(t, res.missing, "expected losses without FEC")

	res = runGoSRTToLibsrtSubscriber(t, "fec,cols:10", 15, 1, 6313, 6314, n)
	t.Logf("with FEC: received %d/%d, corrupted %d, missing %v", res.received, n, res.corrupted, res.missing)
	require.Equal(t, 0, res.corrupted)
	require.Empty(t, res.missing)
}

// Losses in bursts, e.g. of a cellular link: row FEC can't recover more than one loss per row, 2D FEC
// recovers bursts of up to cols packets with the columns.
func TestFECInteropLibsrtPublisherBursts(t *testing.T) {
	n := 480 // the last burst is followed by enough packets to complete its columns

	res := runLibsrtPublisherToGoSRT(t, "fec,cols:5", 50, 4, 6341, 6342, n)
	t.Logf("with row FEC: received %d/%d, corrupted %d, missing %d", res.received, n, res.corrupted, len(res.missing))
	require.NotEmpty(t, res.missing, "expected losses with row FEC")

	for i, filter := range []string{"fec,cols:5,rows:5", "fec,cols:5,rows:5,layout:even", "fec,cols:5,rows:-5"} {
		res = runLibsrtPublisherToGoSRT(t, filter, 50, 4, 6343+2*i, 6344+2*i, n)
		t.Logf("with %s: received %d/%d, corrupted %d, missing %v", filter, res.received, n, res.corrupted, res.missing)
		require.Equal(t, 0, res.corrupted, filter)
		require.Empty(t, res.missing, filter)
	}
}

func TestFECInteropLibsrtSubscriberBursts(t *testing.T) {
	n := 480 // the last burst is followed by enough packets to complete its columns

	res := runGoSRTToLibsrtSubscriber(t, "fec,cols:5", 50, 4, 6351, 6352, n)
	t.Logf("with row FEC: received %d/%d, corrupted %d, missing %d", res.received, n, res.corrupted, len(res.missing))
	require.NotEmpty(t, res.missing, "expected losses with row FEC")

	for i, filter := range []string{"fec,cols:5,rows:5", "fec,cols:5,rows:5,layout:even", "fec,cols:5,rows:-5"} {
		res = runGoSRTToLibsrtSubscriber(t, filter, 50, 4, 6353+2*i, 6354+2*i, n)
		t.Logf("with %s: received %d/%d, corrupted %d, missing %v", filter, res.received, n, res.corrupted, res.missing)
		require.Equal(t, 0, res.corrupted, filter)
		require.Empty(t, res.missing, filter)
	}
}
