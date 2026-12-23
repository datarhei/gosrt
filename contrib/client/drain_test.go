package main

import (
	"testing"
	"time"

	srt "github.com/datarhei/gosrt"
	"github.com/stretchr/testify/require"
)

func TestDrain(t *testing.T) {
	ln, err := srt.Listen("srt", "127.0.0.1:0", srt.DefaultConfig())
	require.NoError(t, err)
	defer ln.Close()

	received := make(chan int, 1)
	go func() {
		req, err := ln.Accept2()
		if err != nil {
			received <- -1
			return
		}

		conn, err := req.Accept()
		if err != nil {
			received <- -1
			return
		}

		total := 0
		buffer := make([]byte, 2048)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				break
			}
			total += n
		}

		received <- total
	}()

	conn, err := srt.Dial("srt", ln.Addr().String(), srt.DefaultConfig())
	require.NoError(t, err)

	block := make([]byte, 1316)
	for range 500 {
		_, err := conn.Write(block)
		require.NoError(t, err)
	}

	// Without waiting, the close discards what hasn't been delivered yet
	require.True(t, drain(conn, drainTimeout))
	conn.Close()

	select {
	case total := <-received:
		require.Equal(t, 500*1316, total)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the listener hasn't finished reading")
	}
}
