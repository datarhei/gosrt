package live

import (
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/stretchr/testify/require"
)

// pushRuns pushes runs of in-order packets with one swapped pair between runs, like a bonding
// sender that sends runs of packets over one path.
func pushRuns(r *receiver, runs, runLen uint32) {
	n := uint32(0)
	for range runs {
		for range runLen {
			r.Push(dropPacket(n))
			n++
		}
		r.Push(dropPacket(n + 1))
		r.Push(dropPacket(n))
		n += 2
	}
}

func TestReorderToleranceDecaysWithLongInOrderRuns(t *testing.T) {
	r := reorderDropReceiver(0, 5)
	pushRuns(r, 10, 60)
	require.Less(t, r.reorderTolerance, uint32(5), "the adaptive tolerance decays between reorder bursts")
}

func TestReorderToleranceMinEqualMaxDoesNotDecay(t *testing.T) {
	r := reorderDropReceiver(0, 5)
	r.minReorderTolerance = 5
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	pushRuns(r, 10, 60)
	require.Equal(t, uint32(5), r.reorderTolerance)
	require.Empty(t, naks, "a swapped pair within the tolerance is never NAKed")
}

func TestReorderToleranceDecaysToMin(t *testing.T) {
	r := reorderDropReceiver(0, 5)
	r.minReorderTolerance = 2
	for n := range uint32(50 * 10) {
		r.Push(dropPacket(n))
	}
	require.Equal(t, uint32(2), r.reorderTolerance, "the tolerance decays, but stops at the min. value")
}

func TestReorderToleranceMinStillReportsLoss(t *testing.T) {
	r := reorderDropReceiver(0, 3)
	r.minReorderTolerance = 3
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	for _, n := range []uint32{0, 1, 3, 4, 5, 6, 7} { // 2 is lost
		r.Push(dropPacket(n))
	}
	require.Equal(t, [][]uint32{{2, 2}}, naks)
}
