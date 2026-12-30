package fec

import (
	"net"
	"sync"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
)

// Reconstructor is responsible for rebuilding lost packets using the FEC control packets of the rows and columns.
//
// A row FEC packet carries the sequence number of the last packet of its row, a column FEC packet the one of
// the last packet of its column. A column takes every cols-th packet, so it's known from the sequence number
// of its FEC packet, whatever the layout. A packet rebuilt from a row may complete a column and vice versa,
// so losses that neither recovers alone are recovered as well.
type Reconstructor struct {
	config Config

	mu sync.Mutex

	packets  map[uint32]packet.Packet  // received and reconstructed data packets, by sequence number
	rows     map[uint32]*ControlPacket // row FEC packets, by the sequence number of the first packet of their row
	columns  map[uint32]*ControlPacket // column FEC packets, by the sequence number of the first packet of their column
	history  uint32                    // number of sequence numbers to keep behind the highest one
	pending  []uint32                  // rebuilt packets whose other group has to be checked
	rebuilt  []packet.Packet           // packets rebuilt by the current call of AddPacket
	numRows  uint32
	cols     uint32
	colsSpan uint32 // distance from the first to the last packet of a column

	highest     circular.Number
	haveHighest bool

	alignBase uint32 // first sequence number of the row of the most recent row FEC packet
	haveAlign bool
}

// NewReconstructor creates a new FEC Reconstructor.
func NewReconstructor(cfg Config) *Reconstructor {
	cols, rows := uint32(cfg.Cols), uint32(max(cfg.NumRows(), 1))

	return &Reconstructor{
		config:   cfg,
		packets:  make(map[uint32]packet.Packet),
		rows:     make(map[uint32]*ControlPacket),
		columns:  make(map[uint32]*ControlPacket),
		history:  4*cols*rows + 64,
		numRows:  rows,
		cols:     cols,
		colsSpan: (rows - 1) * cols,
	}
}

// AddPacket processes an incoming data packet or FEC control packet.
// It returns a slice of recovered packets (if any).
func (r *Reconstructor) AddPacket(p packet.Packet) []packet.Packet {
	if p == nil || p.Header().IsControlPacket {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cols < MinCols {
		return nil
	}

	r.rebuilt = nil

	if IsControlPacket(p) {
		ctrl, err := ParseControlPacket(p)
		if err != nil {
			return nil
		}

		r.updateHighest(ctrl.SNBase)

		if ctrl.GroupIndex == RowGroupIndex {
			base := (ctrl.SNBase - (r.cols - 1)) & packet.MAX_SEQUENCENUMBER

			r.alignBase = base
			r.haveAlign = true

			r.rows[base] = ctrl
			r.tryRow(base)
		} else {
			if r.numRows < 2 {
				// Without columns configured, a column packet can't be used: its column isn't known.
				return nil
			}

			base := (ctrl.SNBase - r.colsSpan) & packet.MAX_SEQUENCENUMBER

			r.columns[base] = ctrl
			r.tryColumn(base)
		}
	} else {
		seq := p.Header().PacketSequenceNumber.Val()
		if _, ok := r.packets[seq]; ok {
			return nil // Duplicate
		}

		r.packets[seq] = p.Clone()
		r.updateHighest(seq)

		r.tryGroupsOf(seq)
	}

	// A rebuilt packet may complete its other group.
	for len(r.pending) != 0 {
		seq := r.pending[0]
		r.pending = r.pending[1:]

		r.tryGroupsOf(seq)
	}

	r.cleanup()

	return r.rebuilt
}

// tryGroupsOf tries to rebuild a packet in the row and the column of the packet with the sequence number seq.
func (r *Reconstructor) tryGroupsOf(seq uint32) {
	if r.haveAlign {
		r.tryRow(r.rowBase(seq))
	}

	if len(r.columns) == 0 {
		return
	}

	// The column of seq starts at seq, seq - cols, ..., seq - (rows-1) * cols.
	for k := range r.numRows {
		base := (seq - k*r.cols) & packet.MAX_SEQUENCENUMBER
		if _, ok := r.columns[base]; ok {
			r.tryColumn(base)
			return
		}
	}
}

func (r *Reconstructor) updateHighest(seq uint32) {
	s := circular.New(seq, packet.MAX_SEQUENCENUMBER)
	if !r.haveHighest || s.Gt(r.highest) {
		r.highest = s
		r.haveHighest = true
	}
}

func (r *Reconstructor) rowBase(seq uint32) uint32 {
	cols := int64(r.cols)

	offset := seqOffset(r.alignBase, seq)

	rows := offset / cols
	if offset%cols < 0 {
		rows--
	}

	return uint32(int64(r.alignBase)+rows*cols) & packet.MAX_SEQUENCENUMBER
}

// cleanup removes packets and FEC packets that are too far behind the highest sequence number.
func (r *Reconstructor) cleanup() {
	if !r.haveHighest || uint32(len(r.packets)+len(r.rows)+len(r.columns)) <= 2*r.history {
		return
	}

	isOld := func(seq uint32) bool {
		s := circular.New(seq, packet.MAX_SEQUENCENUMBER)
		return s.Lt(r.highest) && s.Distance(r.highest) > r.history
	}

	for seq, p := range r.packets {
		if isOld(seq) {
			p.Decommission()
			delete(r.packets, seq)
		}
	}

	for base := range r.rows {
		if isOld(base) {
			delete(r.rows, base)
		}
	}

	for base := range r.columns {
		if isOld(base) {
			delete(r.columns, base)
		}
	}
}

func (r *Reconstructor) tryRow(base uint32) {
	r.tryGroup(r.rows, base, 1, r.cols)
}

func (r *Reconstructor) tryColumn(base uint32) {
	r.tryGroup(r.columns, base, r.cols, r.numRows)
}

// tryGroup rebuilds the missing packet of a group of size packets, step apart, if exactly one is missing.
func (r *Reconstructor) tryGroup(controls map[uint32]*ControlPacket, base, step, size uint32) {
	ctrl, ok := controls[base]
	if !ok {
		return
	}

	missingCount := 0
	var missingSeq uint32

	for i := range size {
		seq := (base + i*step) & packet.MAX_SEQUENCENUMBER
		if _, ok := r.packets[seq]; !ok {
			missingCount++
			missingSeq = seq
		}
	}

	if missingCount == 0 {
		// All packets received, nothing to do.
		delete(controls, base)
		return
	}

	if missingCount > 1 {
		// Can't reconstruct yet.
		return
	}

	// Exactly one missing, reconstruct it.
	tsRecov := ctrl.TimestampRecov
	flagsRecov := ctrl.FlagsRecov
	lengthRecov := ctrl.LengthRecov

	payloadRecov := make([]byte, len(ctrl.PayloadRecov))
	copy(payloadRecov, ctrl.PayloadRecov)

	var addr, localAddr net.Addr
	var destinationSocketId uint32

	for i := range size {
		seq := (base + i*step) & packet.MAX_SEQUENCENUMBER
		if seq == missingSeq {
			continue
		}

		pkt := r.packets[seq]
		header := pkt.Header()

		data := pkt.Data()
		if len(data) > len(payloadRecov) {
			// The FEC payload must cover every packet of the group. If it doesn't, the FEC packet doesn't belong to these packets and would produce garbage.
			delete(controls, base)
			return
		}

		tsRecov ^= header.Timestamp
		flagsRecov ^= byte(header.KeyBaseEncryptionFlag.Val() & 0x03)
		lengthRecov ^= uint16(len(data))

		for j, b := range data {
			payloadRecov[j] ^= b
		}

		addr = header.Addr
		localAddr = header.LocalAddr
		destinationSocketId = header.DestinationSocketId
	}

	delete(controls, base)

	if lengthRecov == 0 || int(lengthRecov) > len(payloadRecov) {
		return // Inconsistent FEC packet
	}

	p := packet.NewPacket(addr)
	header := p.Header()
	header.LocalAddr = localAddr
	header.DestinationSocketId = destinationSocketId
	header.IsControlPacket = false
	header.PacketSequenceNumber = circular.New(missingSeq, packet.MAX_SEQUENCENUMBER)
	header.PacketPositionFlag = packet.SinglePacket
	header.OrderFlag = false
	header.KeyBaseEncryptionFlag = packet.PacketEncryption(flagsRecov & 0x03)
	header.RetransmittedPacketFlag = true
	header.Rebuilt = true
	header.MessageNumber = 1 // The original message number can't be recovered. It must not be 0, because that marks an FEC control packet.
	header.Timestamp = tsRecov

	p.SetData(payloadRecov[:lengthRecov])

	r.packets[missingSeq] = p.Clone() // Keep the reconstructed packet, so it isn't considered missing anymore.
	r.rebuilt = append(r.rebuilt, p)
	r.pending = append(r.pending, missingSeq)
}
