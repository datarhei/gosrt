package srt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSendDropThreshold(t *testing.T) {
	// As in libsrt: the latency of the peer plus SendDropDelay, at least 1 s, plus 20 ms
	tests := []struct {
		latency       time.Duration
		sendDropDelay time.Duration
		threshold     time.Duration
	}{
		{120 * time.Millisecond, 0, 1020 * time.Millisecond},
		{500 * time.Millisecond, 0, 1020 * time.Millisecond},
		{2 * time.Second, 0, 2020 * time.Millisecond},
		{2 * time.Second, 500 * time.Millisecond, 2520 * time.Millisecond},
		{500 * time.Millisecond, 800 * time.Millisecond, 1320 * time.Millisecond},
	}

	for _, tc := range tests {
		config := DefaultConfig()
		config.SendDropDelay = tc.sendDropDelay

		c := &srtConn{config: config}
		require.Equal(t, uint64(tc.threshold.Microseconds()), c.sendDropThreshold(uint64(tc.latency.Microseconds())), "latency %s, SendDropDelay %s", tc.latency, tc.sendDropDelay)
	}
}

func TestSendDropDelayDefault(t *testing.T) {
	// As in libsrt in live mode
	require.Equal(t, time.Duration(0), DefaultConfig().SendDropDelay)

	config := DefaultConfig()
	config.SendDropDelay = -time.Millisecond
	require.Error(t, config.Validate())
}
