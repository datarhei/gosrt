package live

import (
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/stretchr/testify/require"
)

func TestPeriodicNAKSkipsFreshLoss(t *testing.T) {
	r := reorderDropReceiver(0, 5)
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	for _, n := range []uint32{0, 1, 4, 5} { // 2..3 missing, 2 newer packets: within the tolerance
		r.Push(dropPacket(n))
	}
	r.Tick(1_000_000) // the periodic NAK interval passed
	require.Empty(t, naks, "a gap within the reorder tolerance is not reported by the periodic NAK")
	for _, n := range []uint32{6, 7, 8, 9} { // the TTL expires
		r.Push(dropPacket(n))
	}
	require.Equal(t, [][]uint32{{2, 3}}, naks)
	r.Tick(2_000_000) // from now on the periodic NAK reports it too
	require.Equal(t, []uint32{2, 3}, naks[len(naks)-1])
}

func TestPeriodicNAKReportsPartlyFreshGap(t *testing.T) {
	r := reorderDropReceiver(0, 2)
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	for _, n := range []uint32{0, 3, 4, 5} { // 1..2 missing, TTL expired: NAKed
		r.Push(dropPacket(n))
	}
	require.Equal(t, [][]uint32{{1, 2}}, naks)
	r.Push(dropPacket(8)) // 6..7 missing, fresh
	r.Tick(1_000_000)
	require.Equal(t, []uint32{1, 2}, naks[len(naks)-1], "the old gap is reported again, the fresh one is not")
}

func TestLatePacketsDoNotAgeLaterGaps(t *testing.T) {
	// two paths: the even packets over the fast one, the odd ones over the slow one, late
	r := reorderDropReceiver(0, 3)
	var naks [][]uint32
	r.sendNAK = func(numbers []circular.Number) { naks = append(naks, nakValues(numbers)) }
	for _, n := range []uint32{0, 2, 4, 6, 8} {
		r.Push(dropPacket(n))
	}
	require.Equal(t, [][]uint32{{1, 1}}, naks, "1 was followed by 3 newer packets")
	// the late ones fill their gaps but don't age the gaps after them (5, 7)
	for _, n := range []uint32{3, 1, 5} {
		r.Push(dropPacket(n))
	}
	require.Equal(t, [][]uint32{{1, 1}}, naks, "late packets don't make the later gaps expire")
	r.Push(dropPacket(7))
	require.Empty(t, r.freshLoss)
}
