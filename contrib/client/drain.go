package main

import (
	"errors"
	"time"

	srt "github.com/datarhei/gosrt"
)

// drainInterval is the time between two checks of the sender's buffer.
const drainInterval = 10 * time.Millisecond

// drainTimeout is how long to wait at most for the delivery of the data at the end of the input. The sender drops
// the packets that are too late by then anyway.
const drainTimeout = 5 * time.Second

// errEndOfInput is the end of the input, as opposed to an error.
var errEndOfInput = errors.New("end of input")

// drain waits until the peer has received and delivered everything that has been written to the connection, or
// until the timeout, and returns whether it has. Closing a connection discards the data that hasn't been sent
// yet, as in libsrt in live mode (SRTO_LINGER is off). The sender's buffer is empty when all packets have been
// acknowledged (or dropped as too late), and the receiver delivers them at the latest after the latency.
func drain(conn srt.Conn, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	stats := srt.Statistics{}

	// The packets of the last Write may still be on their way into the sender's buffer, so the buffer has to be
	// empty twice in a row.
	empty := 0
	for empty < 2 {
		if time.Now().After(deadline) {
			return false
		}

		time.Sleep(drainInterval)

		conn.Stats(&stats)
		if stats.Instantaneous.PktSendBuf == 0 {
			empty++
		} else {
			empty = 0
		}
	}

	// The receiver holds the packets for the latency before it delivers them, and it would discard them if the
	// connection is closed before.
	latency := time.Duration(stats.Instantaneous.MsSendTsbPdDelay) * time.Millisecond
	if remaining := time.Until(deadline); remaining < latency {
		time.Sleep(remaining)
		return false
	}

	time.Sleep(latency)

	return true
}
