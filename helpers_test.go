package srt

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// recvBuffer collects the data a reader receives. Done is closed as soon as it holds at least the expected
// number of bytes, such that a writer can close its connection when the data arrived, instead of after a
// fixed time.
type recvBuffer struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	want int
	done chan struct{}
	once sync.Once
}

func newRecvBuffer(want int) *recvBuffer {
	return &recvBuffer{
		want: want,
		done: make(chan struct{}),
	}
}

func (b *recvBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.buf.Write(p)

	if b.buf.Len() >= b.want {
		b.once.Do(func() { close(b.done) })
	}

	return n, err
}

// Done is closed when the buffer holds at least the expected number of bytes.
func (b *recvBuffer) Done() <-chan struct{} {
	return b.done
}

func (b *recvBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Len()
}

func (b *recvBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// waitOrFail waits until ch is closed. If that takes longer than timeout, the test is marked as failed and
// false is returned. It may be called from any goroutine.
func waitOrFail(t *testing.T, ch <-chan struct{}, timeout time.Duration, msg string) bool {
	t.Helper()

	select {
	case <-ch:
		return true
	case <-time.After(timeout):
		t.Errorf("timeout after %s: %s", timeout, msg)
		return false
	}
}
