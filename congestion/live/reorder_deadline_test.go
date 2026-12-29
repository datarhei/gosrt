package live

import (
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/stretchr/testify/require"
)

// slowTsbpd is when packet n of a stream with one packet every 20 ms (50 packets/s) is due: 1 s after it
// was sent.
func slowTsbpd(n uint32) uint64 {
	return 1_000_000 + uint64(n)*20_000
}

func pushSlow(r *receiver, n uint32) {
	pkt := dropPacket(n)
	pkt.Header().PktTsbpdTime = slowTsbpd(n)
	r.Push(pkt)
}

func TestFreshLossReportedBeforeDeadline(t *testing.T) {
	r := reorderDropReceiver(0, 50)
	r.minReorderTolerance = 50
	r.SetRTT(40_000) // + margin = 60 ms for a retransmission
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }

	// Packet 1 is lost; packet 0 is due at 1.0 s. Packets arrive as they are sent, 1 s before they're due.
	pushSlow(r, 0)
	for n := uint32(2); n <= 30; n++ {
		pushSlow(r, n)
		r.expireFreshLoss(slowTsbpd(n) - 1_000_000)
	}
	require.Empty(t, naks, "30 packets later, the gap is still within the tolerance and far from due")

	// 60 ms before packet 0 is due, the gap is reported although the tolerance (50 packets) isn't used up.
	r.expireFreshLoss(1_000_000 - 60_000 - 1)
	require.Empty(t, naks)
	r.expireFreshLoss(1_000_000 - 60_000)
	require.Equal(t, [][]uint32{{1, 1}}, naks)
	require.Empty(t, r.freshLoss)
}

func TestFreshLossUsesLossRTT(t *testing.T) {
	for lossRTT, reserve := range map[uint64]uint64{
		100_000: 120_000,
		0:       60_000, // Unknown, uses the one of SetRTT
	} {
		r := reorderDropReceiver(0, 50)
		r.SetRTT(40_000)
		r.lossRTT = func(circular.Number) uint64 { return lossRTT }
		var naks [][]uint32
		r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }

		pushSlow(r, 0)
		pushSlow(r, 2)
		r.expireFreshLoss(slowTsbpd(0) - reserve - 1)
		require.Empty(t, naks)
		r.expireFreshLoss(slowTsbpd(0) - reserve)
		require.Equal(t, [][]uint32{{1, 1}}, naks)
	}
}

func TestFreshLossTooLateIsLeftToTolerance(t *testing.T) {
	r := reorderDropReceiver(0, 50)
	r.SetRTT(40_000) // a retransmission needs 60 ms
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }

	// The gap is found only 20 ms before packet 0 is due: a retransmission can't make it, the original
	// might, so it's not reported early.
	pushSlow(r, 0)
	pushSlow(r, 2)
	r.expireFreshLoss(slowTsbpd(0) - 20_000)
	require.Empty(t, naks)
	require.Len(t, r.freshLoss, 1)
}

func TestFreshLossDeadlineKeptWhenSplit(t *testing.T) {
	r := reorderDropReceiver(0, 50)
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }

	pushSlow(r, 0)
	pushSlow(r, 5) // 1-4 missing
	pushSlow(r, 3) // splits the range into 1-2 and 4
	require.Len(t, r.freshLoss, 2)
	for _, l := range r.freshLoss {
		require.Equal(t, slowTsbpd(0), l.deadline)
	}

	r.SetRTT(40_000)
	r.expireFreshLoss(slowTsbpd(0) - 60_000)
	require.Equal(t, [][]uint32{{1, 2, 4, 4}}, naks)
}

func TestFreshLossIgnoresRTTVariance(t *testing.T) {
	r := reorderDropReceiver(0, 50)
	r.SetRTT(40_000)
	r.SetNAKInterval(500_000) // (RTT + 4*RTTVar)/2 on a jittery path: doesn't move the deadline check
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }

	pushSlow(r, 0)
	pushSlow(r, 2)
	r.expireFreshLoss(slowTsbpd(0) - 500_000)
	require.Empty(t, naks, "half a second left: the original still has time")
	r.expireFreshLoss(slowTsbpd(0) - 60_000)
	require.Equal(t, [][]uint32{{1, 1}}, naks)
}

func TestFreshLossWithoutDeadlineWaitsForTolerance(t *testing.T) {
	r := reorderDropReceiver(0, 3)
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	r.freshLoss = []freshLoss{{dropSeq(1), dropSeq(1), 3, 0}}

	r.expireFreshLoss(^uint64(0) / 2)
	require.Empty(t, naks)
	require.Len(t, r.freshLoss, 1)
}

func TestFreshLossReportedThroughTick(t *testing.T) {
	r := reorderDropReceiver(0, 50)
	r.minReorderTolerance = 50
	r.SetRTT(40_000) // + margin = 60 ms for a retransmission

	type nak struct {
		now  uint64
		list []uint32
	}
	var naks []nak
	now := uint64(0)
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nak{now, nakValues(numbers)}) }

	// One packet every 20 ms, arriving when it's sent, 1 s before it's due; packet 1 is lost. The tolerance
	// (50 packets) would report the gap after 1 s, too late for a retransmission. Tick runs every 10 ms.
	next := uint32(0)
	for ; now <= 1_000_000; now += 10_000 {
		for ; slowTsbpd(next)-1_000_000 <= now; next++ {
			if next != 1 {
				pushSlow(r, next)
			}
		}
		r.Tick(now)
		if len(naks) != 0 {
			break
		}
	}

	require.NotEmpty(t, naks)
	require.Equal(t, nak{1_000_000 - 60_000, []uint32{1, 1}}, naks[0], "reported by Tick 60 ms before packet 0 is due")
	require.Less(t, next, uint32(52), "before the tolerance expired")
}
