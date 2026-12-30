package fec

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

type fecEvent struct {
	after uint32 // offset from the ISN of the data packet after which the FEC packet is sent
	index int8
}

// expectedEvents is a model of libsrt's sender (ConfigureColumns, feedSource, packControlPacket): the FEC
// packets in the order they're sent for n packets from the ISN. A column FEC packet comes before the row's.
func expectedEvents(cfg Config, n int) []fecEvent {
	cols, rows := cfg.Cols, cfg.NumRows()
	events := []fecEvent{}

	for off := range n {
		if cfg.HasColumns() {
			c := off % cols
			start := c // first offset of the column c
			if cfg.Layout != "even" {
				start += (c % rows) * cols
			}

			if off >= start && (off-start)%(rows*cols) == (rows-1)*cols {
				events = append(events, fecEvent{uint32(off), int8(c)})
			}
		}

		if cfg.HasRows() && off%cols == cols-1 {
			events = append(events, fecEvent{uint32(off), RowGroupIndex})
		}
	}

	return events
}

func TestGeneratorColumns(t *testing.T) {
	for _, filter := range []string{
		"fec,cols:4,rows:3,layout:even",
		"fec,cols:4,rows:3,layout:staircase",
		"fec,cols:4,rows:-3,layout:even",
		"fec,cols:4,rows:-3",
		"fec,cols:3,rows:5",
		"fec,cols:5,rows:2",
	} {
		for _, isn := range []uint32{0, 1000, packet.MAX_SEQUENCENUMBER - 17} {
			t.Run(fmt.Sprintf("%s/%d", filter, isn), func(t *testing.T) {
				cfg := mustParse(t, filter)
				rnd := rand.New(rand.NewSource(int64(isn)))
				n := 6 * cfg.Cols * cfg.NumRows()
				pkts := randomPackets(rnd, isn, n)

				g := NewGenerator(cfg, isn)
				events := []fecEvent{}

				for i, p := range pkts {
					for _, fecPkt := range g.AddPacket(p) {
						ctrl, err := ParseControlPacket(fecPkt)
						require.NoError(t, err)

						// The FEC packet carries the sequence number of the last packet of its group
						require.Equal(t, p.Header().PacketSequenceNumber.Val(), ctrl.SNBase)
						events = append(events, fecEvent{uint32(i), ctrl.GroupIndex})

						// It is the XOR of the packets of its group
						members := []packet.Packet{}
						if ctrl.GroupIndex == RowGroupIndex {
							members = pkts[i-cfg.Cols+1 : i+1]
						} else {
							for k := range cfg.NumRows() {
								members = append(members, pkts[i-k*cfg.Cols])
							}
						}

						want := newGroup(0)
						for _, m := range members {
							want.add(m)
						}

						require.Equal(t, want.timestampRecov, ctrl.TimestampRecov)
						require.Equal(t, want.flagsRecov, ctrl.FlagsRecov)
						require.Equal(t, want.lengthRecov, ctrl.LengthRecov)
						require.Equal(t, want.payloadRecov, ctrl.PayloadRecov)
					}
				}

				require.Equal(t, expectedEvents(cfg, n), events)
			})
		}
	}
}

// With column FEC, a sender that skips packets (dropped before being sent) doesn't send FEC packets for
// incomplete columns, and the following ones are right again.
func TestGeneratorColumnsWithGaps(t *testing.T) {
	cfg := mustParse(t, "fec,cols:4,rows:3")
	rnd := rand.New(rand.NewSource(7))
	pkts := randomPackets(rnd, 0, 10*12)

	g := NewGenerator(cfg, 0)
	events := []fecEvent{}

	for i, p := range pkts {
		if i == 30 || (i >= 50 && i < 70) {
			continue
		}

		for _, fecPkt := range g.AddPacket(p) {
			ctrl, err := ParseControlPacket(fecPkt)
			require.NoError(t, err)
			events = append(events, fecEvent{uint32(i), ctrl.GroupIndex})
		}
	}

	// The groups without a gap are the same as without gaps
	want := []fecEvent{}
	for _, e := range expectedEvents(cfg, len(pkts)) {
		var members []int
		if e.index == RowGroupIndex {
			for k := range cfg.Cols {
				members = append(members, int(e.after)-k)
			}
		} else {
			for k := range cfg.NumRows() {
				members = append(members, int(e.after)-k*cfg.Cols)
			}
		}

		if !slices.ContainsFunc(members, func(i int) bool { return i == 30 || (i >= 50 && i < 70) }) {
			want = append(want, e)
		}
	}

	require.Equal(t, want, events)
}

// receive feeds the packets to a new reconstructor, without the lost data packets, and returns the
// sequence numbers of the recovered packets. Recovered packets are checked against the originals.
func receive(t *testing.T, cfg Config, out []packet.Packet, lost map[uint32]bool) map[uint32]bool {
	t.Helper()

	originals := map[uint32]packet.Packet{}
	for _, p := range out {
		if !IsControlPacket(p) {
			originals[p.Header().PacketSequenceNumber.Val()] = p
		}
	}

	r := NewReconstructor(cfg)
	recovered := map[uint32]bool{}

	for _, p := range out {
		if !IsControlPacket(p) && lost[p.Header().PacketSequenceNumber.Val()] {
			continue
		}

		for _, rp := range r.AddPacket(p) {
			seq := rp.Header().PacketSequenceNumber.Val()
			require.True(t, lost[seq], "recovered %d, which wasn't lost", seq)
			require.False(t, recovered[seq], "recovered %d twice", seq)
			requireSamePacket(t, originals[seq], rp)
			recovered[seq] = true
		}
	}

	return recovered
}

// With 2D FEC, any two losses in a matrix are recovered: in the same row, they're in different columns,
// in the same column, in different rows.
func TestRoundTrip2DRecoversAnyTwoLosses(t *testing.T) {
	for _, filter := range []string{"fec,cols:4,rows:3,layout:even", "fec,cols:4,rows:3", "fec,cols:3,rows:4"} {
		for _, isn := range []uint32{0, packet.MAX_SEQUENCENUMBER - 20} {
			cfg := mustParse(t, filter)
			matrix := cfg.Cols * cfg.NumRows()
			rnd := rand.New(rand.NewSource(int64(isn)))
			out := generate(t, cfg, isn, randomPackets(rnd, isn, 4*matrix))

			// The second matrix: with the staircase layout, the first rows aren't in a column.
			for a := matrix; a < 2*matrix; a++ {
				for b := a + 1; b < 2*matrix; b++ {
					lost := map[uint32]bool{
						(isn + uint32(a)) & packet.MAX_SEQUENCENUMBER: true,
						(isn + uint32(b)) & packet.MAX_SEQUENCENUMBER: true,
					}

					require.Equal(t, lost, receive(t, cfg, out, lost), "%s isn %d, lost %d and %d", filter, isn, a, b)
				}
			}
		}
	}
}

func TestRoundTrip2DPatterns(t *testing.T) {
	tests := []struct {
		name        string
		filter      string
		lost        []uint32 // offsets from 100, i.e. in the third matrix of 5x3
		unrecovered []uint32
	}{
		{"row: one per row", "fec,cols:5", []uint32{0, 6, 12}, nil},
		{"row: burst", "fec,cols:5", []uint32{2, 3, 4}, []uint32{2, 3, 4}},
		{"columns only: burst of cols", "fec,cols:5,rows:-3", []uint32{1, 2, 3, 4, 5}, nil},
		{"columns only: two in a column", "fec,cols:5,rows:-3,layout:even", []uint32{1, 6}, []uint32{1, 6}},
		{"2D: burst of cols", "fec,cols:5,rows:3", []uint32{1, 2, 3, 4, 5}, nil},
		{"2D: row and column together", "fec,cols:5,rows:3,layout:even", []uint32{2, 3, 8}, nil},
		{"2D: a whole row and more", "fec,cols:5,rows:3,layout:even", []uint32{0, 1, 2, 3, 4, 6}, nil},
		{"2D: two rows with two in columns", "fec,cols:5,rows:3,layout:even", []uint32{0, 1, 2, 3, 4, 5, 7}, []uint32{0, 2, 5, 7}},
		{"2D: square", "fec,cols:5,rows:3,layout:even", []uint32{2, 3, 7, 8}, []uint32{2, 3, 7, 8}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustParse(t, tc.filter)
			// Starting at 100 - 2*15, so 100 is the beginning of the third 5x3 matrix
			isn := uint32(70)
			rnd := rand.New(rand.NewSource(1))
			out := generate(t, cfg, isn, randomPackets(rnd, isn, 7*15))

			lost := map[uint32]bool{}
			for _, o := range tc.lost {
				lost[100+o] = true
			}

			want := map[uint32]bool{}
			for seq := range lost {
				if !slices.Contains(tc.unrecovered, seq-100) {
					want[seq] = true
				}
			}

			require.Equal(t, want, receive(t, cfg, out, lost))
		})
	}
}

// A receiver with columns configured uses the column packets whatever its layout, because a column is known
// from the sequence number of its FEC packet.
func TestReconstructorColumnsAnyLayout(t *testing.T) {
	sender := mustParse(t, "fec,cols:4,rows:3,layout:staircase")
	receiver := mustParse(t, "fec,cols:4,rows:3,layout:even")

	rnd := rand.New(rand.NewSource(3))
	out := generate(t, sender, 0, randomPackets(rnd, 0, 48))

	lost := map[uint32]bool{13: true, 14: true, 15: true} // in a row, so only the columns recover them
	require.Equal(t, lost, receive(t, receiver, out, lost))
}

func TestReconstructorHistoryIsBounded2D(t *testing.T) {
	cfg := mustParse(t, "fec,cols:10,rows:5")
	rnd := rand.New(rand.NewSource(5))
	out := generate(t, cfg, 0, randomPackets(rnd, 0, 5000))

	r := NewReconstructor(cfg)
	for i, p := range out {
		if i%7 == 0 && !IsControlPacket(p) {
			continue
		}
		r.AddPacket(p)
	}

	require.LessOrEqual(t, uint32(len(r.packets)+len(r.rows)+len(r.columns)), 2*r.history+1)
}
