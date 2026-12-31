package fec

import (
	"sync"

	"github.com/datarhei/gosrt/packet"
)

// group collects the XOR of the packets of a row or a column.
type group struct {
	base  uint32 // sequence number of the first packet of the group
	count int    // number of packets collected

	timestampRecov uint32
	flagsRecov     uint8
	lengthRecov    uint16
	payloadRecov   []byte
}

func newGroup(base uint32) group {
	return group{
		base:         base & packet.MAX_SEQUENCENUMBER,
		payloadRecov: make([]byte, 0, packet.MAX_PAYLOAD_SIZE),
	}
}

func (g *group) add(p packet.Packet) {
	header := p.Header()

	g.timestampRecov ^= header.Timestamp
	g.flagsRecov ^= uint8(header.KeyBaseEncryptionFlag.Val() & 0x03)
	data := p.Data()
	g.lengthRecov ^= uint16(len(data))

	if len(data) > len(g.payloadRecov) {
		g.payloadRecov = append(g.payloadRecov, make([]byte, len(data)-len(g.payloadRecov))...)
	}
	for i, b := range data {
		g.payloadRecov[i] ^= b
	}

	g.count++
}

// advance moves the group by n sequence numbers and empties it.
func (g *group) advance(n uint32) {
	g.base = (g.base + n) & packet.MAX_SEQUENCENUMBER
	g.count = 0
	g.timestampRecov = 0
	g.flagsRecov = 0
	g.lengthRecov = 0
	g.payloadRecov = g.payloadRecov[:0]
}

func (g *group) controlPacket(destinationSocketId uint32, seq uint32, index int8) packet.Packet {
	return WriteControlPacket(destinationSocketId, &ControlPacket{
		SNBase:         seq,
		GroupIndex:     index,
		TimestampRecov: g.timestampRecov,
		FlagsRecov:     g.flagsRecov,
		LengthRecov:    g.lengthRecov,
		PayloadRecov:   g.payloadRecov,
	})
}

// seqOffset returns the distance from base to seq, negative if seq is before base.
func seqOffset(base, seq uint32) int64 {
	offset := int64((seq - base) & packet.MAX_SEQUENCENUMBER)
	if offset > int64(packet.MAX_SEQUENCENUMBER/2) {
		offset -= int64(packet.MAX_SEQUENCENUMBER) + 1
	}

	return offset
}

// Generator is responsible for generating the FEC control packets of the rows and columns.
//
// The packets are arranged in a matrix of cols × rows packets, as in libsrt: a row is cols consecutive
// packets, a column takes the packet at the same position of rows consecutive rows. With the "even" layout,
// all the columns of a matrix start in its first row. With the "staircase" layout, column c starts in row
// c % rows, such that the column FEC packets are spread over the rows instead of being sent all at once.
type Generator struct {
	config Config

	mu sync.Mutex

	row     group
	columns []group
}

func NewGenerator(cfg Config, isn uint32) *Generator {
	g := &Generator{
		config: cfg,
		row:    newGroup(isn),
	}

	if cfg.HasColumns() {
		cols, rows := uint32(cfg.Cols), uint32(cfg.NumRows())

		g.columns = make([]group, cols)
		for c := range cols {
			base := isn + c
			if cfg.Layout != "even" {
				base += (c % rows) * cols
			}

			g.columns[c] = newGroup(base)
		}
	}

	return g
}

// AddPacket processes an outgoing data packet and potentially generates FEC control packets.
// Returns a slice of FEC control packets that are ready to be sent. If a column and the row are complete
// with this packet, the column's comes first, as in libsrt.
func (g *Generator) AddPacket(p packet.Packet) []packet.Packet {
	header := p.Header()

	if header.IsControlPacket || header.RetransmittedPacketFlag {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	cols := int64(g.config.Cols)
	seq := header.PacketSequenceNumber.Val()

	offset := seqOffset(g.row.base, seq)
	if offset < 0 {
		return nil // Belongs to a row that has already been finished.
	}

	if offset >= cols {
		// Skipped ahead, the current row can't be completed anymore.
		g.row.advance(uint32(offset / cols * cols))
		offset %= cols
	}

	var fecPkts []packet.Packet

	if g.columns != nil {
		if fecPkt := g.addToColumn(p, int(offset)); fecPkt != nil {
			fecPkts = append(fecPkts, fecPkt)
		}
	}

	g.row.add(p)

	if offset != cols-1 {
		return fecPkts
	}

	// This was the last packet of the row.
	if g.config.HasRows() && g.row.count == int(cols) {
		fecPkts = append(fecPkts, g.row.controlPacket(header.DestinationSocketId, seq, RowGroupIndex))
	}

	g.row.advance(uint32(cols))

	return fecPkts
}

// addToColumn adds the packet to the column c and returns the column's FEC packet if it's complete.
func (g *Generator) addToColumn(p packet.Packet, c int) packet.Packet {
	cols, rows := int64(g.config.Cols), int64(g.config.NumRows())
	matrix := cols * rows
	seq := p.Header().PacketSequenceNumber.Val()

	column := &g.columns[c]

	offset := seqOffset(column.base, seq)
	if offset < 0 {
		// With the staircase layout, the first rows aren't in a column yet.
		return nil
	}

	if offset >= matrix {
		// Skipped ahead, the current column can't be completed anymore.
		column.advance(uint32(offset / matrix * matrix))
		offset %= matrix
	}

	column.add(p)

	if offset/cols != rows-1 {
		return nil
	}

	// This was the last packet of the column.
	var fecPkt packet.Packet
	if column.count == int(rows) {
		fecPkt = column.controlPacket(p.Header().DestinationSocketId, seq, int8(c))
	}

	column.advance(uint32(matrix))

	return fecPkt
}
