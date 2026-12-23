package srt

import (
	"errors"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeSocketBuffer is a socket buffer that refuses sizes above limit (like macOS), and reports at most capped
// bytes (like Linux, without the doubling), if they are not 0.
type fakeSocketBuffer struct {
	size   int
	limit  int
	capped int
	sets   []int
}

func (b *fakeSocketBuffer) get() (int, error) {
	return b.size, nil
}

func (b *fakeSocketBuffer) set(size int) error {
	b.sets = append(b.sets, size)

	if b.limit != 0 && size > b.limit {
		return errors.New("no buffer space available")
	}

	b.size = size
	if b.capped != 0 {
		b.size = min(size, b.capped)
	}

	return nil
}

func TestSetSocketBuffer(t *testing.T) {
	t.Run("enlarge", func(t *testing.T) {
		b := &fakeSocketBuffer{size: 1000}
		r := setSocketBuffer(10000, b.get, b.set)

		require.Equal(t, socketBufferResult{before: 1000, requested: 10000, after: 10000}, r)
		require.NotContains(t, r.String(), "capped")
	})

	t.Run("never reduce", func(t *testing.T) {
		b := &fakeSocketBuffer{size: 20000}
		r := setSocketBuffer(10000, b.get, b.set)

		require.Equal(t, socketBufferResult{before: 20000, requested: 10000, after: 20000}, r)
		require.Empty(t, b.sets)
	})

	t.Run("refused", func(t *testing.T) {
		// The size is halved until the OS accepts it
		b := &fakeSocketBuffer{size: 1000, limit: 3000}
		r := setSocketBuffer(10000, b.get, b.set)

		require.Equal(t, []int{10000, 5000, 2500}, b.sets)
		require.Equal(t, socketBufferResult{before: 1000, requested: 10000, after: 2500}, r)
		require.Contains(t, r.String(), "capped by the OS")
	})

	t.Run("refused down to the current size", func(t *testing.T) {
		b := &fakeSocketBuffer{size: 4000, limit: 3000}
		r := setSocketBuffer(10000, b.get, b.set)

		require.Equal(t, []int{10000, 5000}, b.sets)
		require.Equal(t, socketBufferResult{before: 4000, requested: 10000, after: 4000}, r)
	})

	t.Run("capped", func(t *testing.T) {
		b := &fakeSocketBuffer{size: 1000, capped: 4000}
		r := setSocketBuffer(10000, b.get, b.set)

		require.Equal(t, socketBufferResult{before: 1000, requested: 10000, after: 4000}, r)
		require.Contains(t, r.String(), "capped by the OS")
	})

	t.Run("unknown size", func(t *testing.T) {
		set := []int{}
		r := setSocketBuffer(10000, func() (int, error) { return 0, errors.New("unknown") }, func(size int) error {
			set = append(set, size)
			return nil
		})

		require.Equal(t, []int{10000}, set)
		require.Equal(t, socketBufferResult{before: -1, requested: 10000, after: -1}, r)
	})
}

func TestUDPReceiveBufferSizeDefault(t *testing.T) {
	// As in libsrt, the receive buffer in packets times MSS
	config := DefaultConfig()
	require.Equal(t, 8192*1500, config.udpReceiveBufferSize())

	config.ReceiverBufferSize = 1472 * 100
	require.NoError(t, config.Validate())
	require.Equal(t, 100*1500, config.udpReceiveBufferSize())

	config.UDPReceiveBufferSize = 1000000
	require.Equal(t, 1000000, config.udpReceiveBufferSize())
}

func TestValidateUDPBufferSize(t *testing.T) {
	config := DefaultConfig()
	config.UDPReceiveBufferSize = 1499
	require.ErrorContains(t, config.Validate(), "UDPReceiveBufferSize must be at least MSS")

	config = DefaultConfig()
	config.UDPSendBufferSize = 1499
	require.ErrorContains(t, config.Validate(), "UDPSendBufferSize must be at least MSS")

	config = DefaultConfig()
	config.UDPReceiveBufferSize = 1500
	config.UDPSendBufferSize = 1500
	require.NoError(t, config.Validate())
}

// waitForLog returns the first message of the topic that contains substr.
func waitForLog(t *testing.T, logger Logger, topic, substr string) string {
	t.Helper()

	timeout := time.After(2 * time.Second)
	for {
		select {
		case l := <-logger.Listen():
			if l.Topic == topic && strings.Contains(l.Message, substr) {
				return l.Message
			}
		case <-timeout:
			require.FailNow(t, "no log message", "%s: %s", topic, substr)
			return ""
		}
	}
}

// requireSocketBuffer checks that the socket's buffer is what has been logged, and on macOS, where the size
// isn't capped below a few MB, that it's what has been requested.
func requireSocketBuffer(t *testing.T, pc net.PacketConn, receive bool, message string, requested int) {
	t.Helper()

	raw, err := pc.(*net.UDPConn).SyscallConn()
	require.NoError(t, err)

	size, err := socketBufferSize(raw, receive)
	require.NoError(t, err)

	require.Contains(t, message, "requested "+strconv.Itoa(requested)+" bytes")
	require.Contains(t, message, "is "+strconv.Itoa(size)+" bytes")

	if runtime.GOOS == "darwin" {
		require.Equal(t, requested, size)
	}
}

func TestListenUDPBuffers(t *testing.T) {
	config := DefaultConfig()
	config.UDPReceiveBufferSize = 1 << 20
	config.UDPSendBufferSize = 1 << 19
	config.Logger = NewLogger([]string{"listen"})

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer ln.Close()

	pc := ln.(*listener).pc.PacketConn

	message := waitForLog(t, config.Logger, "listen", "UDP receive buffer")
	requireSocketBuffer(t, pc, true, message, 1<<20)

	message = waitForLog(t, config.Logger, "listen", "UDP send buffer")
	requireSocketBuffer(t, pc, false, message, 1<<19)
}

func TestDialUDPBuffers(t *testing.T) {
	ln, err := Listen("srt", "127.0.0.1:6003", DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	go ln.Accept(func(req ConnRequest) ConnType { return SUBSCRIBE })

	// By default, the receive buffer in packets times MSS, as in libsrt, and the OS default for the send buffer
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"dial"})

	conn, err := Dial("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	defer conn.Close()

	// The messages are queued synchronously, they are all there when Dial returns
	messages := []string{}
	for len(config.Logger.Listen()) != 0 {
		l := <-config.Logger.Listen()
		messages = append(messages, l.Message)
	}

	logged := strings.Join(messages, "\n")
	require.Contains(t, logged, "UDP receive buffer: requested 12288000 bytes")
	require.NotContains(t, logged, "UDP send buffer")
}
