package live

import (
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/stretchr/testify/require"
)

// delayReceiver has a reorder tolerance of 50 packets, capped at maxDelay microseconds, and a clock the test sets.
func delayReceiver(maxDelay uint64, clock *uint64) (*receiver, *[][]uint32) {
	r := reorderDropReceiver(0, 50)
	r.minReorderTolerance = 50
	r.maxReorderDelay = maxDelay
	r.now = func() uint64 { return *clock }
	naks := &[][]uint32{}
	r.sendNAK = func(numbers []circular.Number) { *naks = append(*naks, nakValues(numbers)) }
	return r, naks
}

func TestFreshLossReportedAfterMaxDelay(t *testing.T) {
	clock := uint64(100_000)
	r, naks := delayReceiver(150_000, &clock)

	// Packet 1 is lost; packets 0 and 2 are due in 1 s: far from the deadline, and only one packet followed
	// the gap, so neither the tolerance nor the deadline check reports it.
	pushSlow(r, 0)
	pushSlow(r, 2)
	r.expireFreshLoss(249_999)
	require.Empty(t, *naks, "younger than 150 ms")

	r.expireFreshLoss(250_000)
	require.Equal(t, [][]uint32{{1, 1}}, *naks)
	require.Empty(t, r.freshLoss)
}

func TestFreshLossWithoutMaxDelayWaitsForTolerance(t *testing.T) {
	clock := uint64(100_000)
	r, naks := delayReceiver(0, &clock)

	pushSlow(r, 0)
	pushSlow(r, 2)
	r.expireFreshLoss(600_000)
	require.Empty(t, *naks, "no limit in time: the gap waits for the tolerance or its deadline")
	require.Len(t, r.freshLoss, 1)
}

func TestFreshLossFilledBeforeMaxDelay(t *testing.T) {
	clock := uint64(100_000)
	r, naks := delayReceiver(150_000, &clock)

	pushSlow(r, 0)
	pushSlow(r, 2)
	clock = 200_000
	pushSlow(r, 1) // only late
	r.expireFreshLoss(300_000)
	require.Empty(t, *naks)
	require.Empty(t, r.freshLoss)
}

func TestFreshLossMaxDelayKeptWhenSplit(t *testing.T) {
	clock := uint64(100_000)
	r, naks := delayReceiver(150_000, &clock)

	pushSlow(r, 0)
	pushSlow(r, 5) // 1-4 missing, found at 100 ms
	clock = 200_000
	pushSlow(r, 3) // splits the range into 1-2 and 4: both keep the time they were found
	require.Len(t, r.freshLoss, 2)

	r.expireFreshLoss(250_000)
	require.Equal(t, [][]uint32{{1, 2, 4, 4}}, *naks)
}

func TestFreshLossMaxDelayCountsFromItsOwnGap(t *testing.T) {
	clock := uint64(100_000)
	r, naks := delayReceiver(150_000, &clock)

	pushSlow(r, 0)
	pushSlow(r, 2) // 1 missing, found at 100 ms
	clock = 200_000
	pushSlow(r, 4) // 3 missing, found at 200 ms
	r.expireFreshLoss(250_000)
	require.Equal(t, [][]uint32{{1, 1}}, *naks)
	r.expireFreshLoss(350_000)
	require.Equal(t, [][]uint32{{1, 1}, {3, 3}}, *naks)
}
