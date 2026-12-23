package main

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

// oddReader returns the data in pieces of the given lengths, like a pipe.
type oddReader struct {
	data   []byte
	pieces []int
	i      int
}

func (o *oddReader) Read(p []byte) (int, error) {
	if len(o.data) == 0 {
		return 0, io.EOF
	}

	n := min(len(p), len(o.data), o.pieces[o.i%len(o.pieces)])
	o.i++

	copy(p, o.data[:n])
	o.data = o.data[n:]

	return n, nil
}

// readBlocks reads like the client's copy loop, and returns the lengths of the reads and the data.
func readBlocks(t *testing.T, r io.Reader) ([]int, []byte) {
	t.Helper()

	lengths := []int{}
	data := []byte{}
	buffer := make([]byte, 2048)

	for {
		n, err := r.Read(buffer)
		if err == io.EOF {
			return lengths, data
		}
		require.NoError(t, err)

		lengths = append(lengths, n)
		data = append(data, buffer[:n]...)
	}
}

func TestBlockReader(t *testing.T) {
	data := make([]byte, 10*1316+500)
	for i := range data {
		data[i] = byte(i)
	}

	sources := map[string]io.Reader{
		"one byte": iotest.OneByteReader(bytes.NewReader(data)),
		"odd":      &oddReader{data: data, pieces: []int{2048, 731, 1, 1500, 999}},
	}

	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			lengths, got := readBlocks(t, newBlockReader(io.NopCloser(source), 1316))

			want := []int{}
			for range 10 {
				want = append(want, 1316)
			}
			want = append(want, 500)

			require.Equal(t, want, lengths)
			require.Equal(t, data, got)
		})
	}
}

func TestBlockReaderWithoutBlocks(t *testing.T) {
	// The lengths of a plain read from a stream aren't a multiple of 188 bytes
	lengths, _ := readBlocks(t, &oddReader{data: make([]byte, 5000), pieces: []int{2048, 731}})
	require.Equal(t, []int{2048, 731, 2048, 173}, lengths)
}

func TestBlockSize(t *testing.T) {
	tests := map[string]int{
		"srt://127.0.0.1:6001":                         1316,
		"srt://127.0.0.1:6001?payloadsize=1456":        1316,
		"srt://127.0.0.1:6001?payloadsize=500":         376,
		"srt://127.0.0.1:6001?mss=1300":                1128,
		"srt://127.0.0.1:6001?mss=200&payloadsize=150": 188,
		"udp://127.0.0.1:6000":                         1316,
		"-":                                            1316,
		"file:///tmp/out.ts":                           1316,
	}

	for to, want := range tests {
		require.Equal(t, want, blockSize(to), to)
	}
}
