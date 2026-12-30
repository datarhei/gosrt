package live

import (
	"net"
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/congestion"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func mockLiveRecv(onSendACK func(seq circular.Number, light bool), onSendNAK func(list []circular.Number), onDeliver func(p packet.Packet)) *receiver {
	recv := NewReceiver(ReceiveConfig{
		InitialSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		PeriodicACKInterval:   10,
		PeriodicNAKInterval:   20,
		OnSendACK:             onSendACK,
		OnSendNAK:             onSendNAK,
		OnDeliver:             onDeliver,
	})

	return recv.(*receiver)
}

// A packet rebuilt by the FEC filter carries the retransmitted flag, but isn't counted as a received
// retransmit (as libsrt's pktRcvFilterSupply).
func TestRecvCountsRebuiltPacketsApartFromRetransmits(t *testing.T) {
	recv := mockLiveRecv(nil, func(list []circular.Number) {}, func(p packet.Packet) {})
	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(seq uint32, retransmitted, rebuilt bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(seq + 1)
		p.Header().RetransmittedPacketFlag = retransmitted
		p.Header().Rebuilt = rebuilt
		p.SetData(make([]byte, 100))
		recv.Push(p)
	}

	push(0, false, false)
	push(2, false, false)
	push(1, true, true) // rebuilt by FEC
	push(4, false, false)
	push(3, true, false) // a retransmit

	s := recv.Stats()
	require.Equal(t, uint64(1), s.PktRetrans)
	require.Equal(t, uint64(1), s.PktFilterSupply)
	require.Equal(t, uint64(100), s.ByteFilterSupply)

	// As in libsrt, only the packets from the network are counted as received
	require.Equal(t, uint64(4), s.Pkt)
	require.Equal(t, uint64(400), s.Byte)
}

func TestRecvSequence(t *testing.T) {
	nACK := 0
	nNAK := 0
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			nACK++
		},
		func(list []circular.Number) {
			nNAK++
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, 0, nACK)
	require.Equal(t, 0, nNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())

	recv.Tick(1)

	require.Equal(t, 0, nACK)
	require.Equal(t, 0, nNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())

	recv.Tick(10) // ACK period

	require.Equal(t, 1, nACK)
	require.Equal(t, 0, nNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(9), recv.lastACKSequenceNumber.Val())

	require.Exactly(t, []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, numbers)
}

func TestRecvTSBPD(t *testing.T) {
	numbers := []uint32{}
	recv := mockLiveRecv(
		nil,
		nil,
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 20 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())

	recv.Tick(10) // ACK period

	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(19), recv.lastACKSequenceNumber.Val())

	require.Exactly(t, []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, numbers)
}

func TestRecvNAK(t *testing.T) {
	seqACK := uint32(0)
	seqNAK := []uint32{}
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			seqACK = seq.Val()
		},
		func(list []circular.Number) {
			seqNAK = []uint32{}
			for _, sn := range list {
				seqNAK = append(seqNAK, sn.Val())
			}
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{}, seqNAK)
	require.Equal(t, uint32(4), recv.maxSeenSequenceNumber.Val())

	for i := 7; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())

	recv.Tick(10) // ACK period

	require.Equal(t, uint32(10), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
}

func TestRecvPeriodicNAK(t *testing.T) {
	seqACK := uint32(0)
	seqNAK := []uint32{}
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			seqACK = seq.Val()
		},
		func(list []circular.Number) {
			seqNAK = []uint32{}
			for _, sn := range list {
				seqNAK = append(seqNAK, sn.Val())
			}
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(50 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{}, seqNAK)
	require.Equal(t, uint32(4), recv.maxSeenSequenceNumber.Val())

	for i := 7; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(50 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())

	recv.Tick(10) // ACK period

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())

	recv.Tick(20) // ACK period, NAK period

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
}

func TestRecvACK(t *testing.T) {
	seqACK := uint32(0)
	seqNAK := []uint32{}
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			seqACK = seq.Val()
		},
		func(list []circular.Number) {
			seqNAK = []uint32{}
			for _, sn := range list {
				seqNAK = append(seqNAK, sn.Val())
			}
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(10 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{}, seqNAK)
	require.Equal(t, uint32(4), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(0), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{}, numbers)

	for i := 7; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(30 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{5, 6}, seqNAK)
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(0), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{}, numbers)

	for i := 15; i < 20; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(30 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint32(0), seqACK)
	require.Equal(t, []uint32{10, 14}, seqNAK)
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(0), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(0), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{}, numbers)

	recv.Tick(10)

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{10, 14}, seqNAK)
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(5), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(0), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{}, numbers)

	recv.Tick(20)

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{5, 6, 10, 14}, seqNAK)
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(5), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(5), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, numbers)

	recv.Tick(30)

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{5, 6, 10, 14}, seqNAK)
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(5), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(5), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, numbers)

	for i := 5; i < 7; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(30 + i + 1)

		recv.Push(p)
	}

	recv.Tick(40)

	require.Equal(t, uint32(10), seqACK)
	require.Equal(t, []uint32{10, 14}, seqNAK)
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint32(10), recv.lastACKSequenceNumber.Inc().Val())
	require.Equal(t, uint32(10), recv.lastDeliveredSequenceNumber.Inc().Val())
	require.Exactly(t, []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, numbers)
}

func TestRecvDropTooLate(t *testing.T) {
	recv := mockLiveRecv(
		nil,
		nil,
		nil,
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	recv.Tick(10) // ACK period

	stats := recv.Stats()

	require.Equal(t, uint32(9), recv.lastACKSequenceNumber.Val())
	require.Equal(t, uint32(9), recv.lastDeliveredSequenceNumber.Val())
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint64(0), stats.PktDrop)

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(3), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(4)

	recv.Push(p)

	stats = recv.Stats()

	// As in libsrt, a belated packet is counted as belated, not as dropped
	require.Equal(t, uint64(1), stats.PktBelated)
	require.Equal(t, uint64(0), stats.PktDrop)
}

func TestRecvDropAlreadyACK(t *testing.T) {
	recv := mockLiveRecv(
		nil,
		nil,
		nil,
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	for i := 5; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(10 + i + 1)

		recv.Push(p)
	}

	recv.Tick(10) // ACK period

	stats := recv.Stats()

	require.Equal(t, uint32(9), recv.lastACKSequenceNumber.Val())
	require.Equal(t, uint32(4), recv.lastDeliveredSequenceNumber.Val())
	require.Equal(t, uint32(9), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint64(0), stats.PktDrop)

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(6), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(7)

	recv.Push(p)

	stats = recv.Stats()

	// As in libsrt, a packet below the ACK is counted as belated, not as dropped
	require.Equal(t, uint64(1), stats.PktBelated)
	require.Equal(t, uint64(0), stats.PktDrop)
}

func TestRecvDropAlreadyRecvNoACK(t *testing.T) {
	recv := mockLiveRecv(
		nil,
		nil,
		nil,
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	for i := 5; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(10 + i + 1)

		recv.Push(p)
	}

	recv.Tick(10) // ACK period

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(10+i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(20 + i + 1)

		recv.Push(p)
	}

	stats := recv.Stats()

	require.Equal(t, uint32(9), recv.lastACKSequenceNumber.Val())
	require.Equal(t, uint32(4), recv.lastDeliveredSequenceNumber.Val())
	require.Equal(t, uint32(19), recv.maxSeenSequenceNumber.Val())
	require.Equal(t, uint64(0), stats.PktDrop)

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(15), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(20 + 6)

	recv.Push(p)

	stats = recv.Stats()

	// A packet that is already in the buffer is a duplicate, not a dropped packet
	require.Equal(t, uint64(1), stats.PktDuplicate)
	require.Equal(t, uint64(0), stats.PktDrop)
}

func TestRecvFlush(t *testing.T) {
	recv := mockLiveRecv(
		nil,
		nil,
		nil,
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, 10, recv.packetList.Len())

	recv.Flush()

	require.Equal(t, 0, recv.packetList.Len())
}

func TestRecvPeriodicACKLite(t *testing.T) {
	liteACK := false
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			liteACK = light
		},
		nil,
		nil,
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 100 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(10 + i + 1)

		recv.Push(p)
	}

	require.Equal(t, false, liteACK)

	recv.Tick(1)

	require.Equal(t, true, liteACK)
}

func TestSkipTooLate(t *testing.T) {
	seqACK := uint32(0)
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			seqACK = seq.Val()
		},
		nil,
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 5 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	recv.Tick(10)

	require.Equal(t, uint32(5), seqACK)
	require.Equal(t, []uint32{0, 1, 2, 3, 4}, numbers)

	for i := 5; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(3+i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(13 + i + 1)

		recv.Push(p)
	}

	recv.Tick(20)

	require.Equal(t, uint32(13), seqACK)
	require.Equal(t, []uint32{0, 1, 2, 3, 4, 8, 9}, numbers)
}

func TestIssue67(t *testing.T) {
	ackNumbers := []uint32{}
	nakNumbers := [][2]uint32{}
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			ackNumbers = append(ackNumbers, seq.Val())
		},
		func(list []circular.Number) {
			nakNumbers = append(nakNumbers, [2]uint32{list[0].Val(), list[1].Val()})
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(0, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 1

	recv.Push(p)

	recv.Tick(10)
	recv.Tick(20)
	recv.Tick(30)
	recv.Tick(40)
	recv.Tick(50)
	recv.Tick(60)
	recv.Tick(70)
	recv.Tick(80)
	recv.Tick(90)

	require.Equal(t, []uint32{1, 1, 1, 1, 1, 1, 1, 1, 1}, ackNumbers)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(12, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 121

	recv.Push(p)

	require.Equal(t, [][2]uint32{
		{1, 11},
	}, nakNumbers)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(1, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 11

	recv.Push(p)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(11, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 111

	recv.Push(p)

	recv.Tick(100)

	require.Equal(t, []uint32{1, 1, 1, 1, 1, 1, 1, 1, 1, 2}, ackNumbers)

	recv.Tick(110)

	require.Equal(t, []uint32{1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2}, ackNumbers)

	recv.Tick(120)

	require.Equal(t, []uint32{1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 13}, ackNumbers)

	recv.Tick(130)

	require.Equal(t, []uint32{1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 13, 13}, ackNumbers)
}

func TestRecvBelated(t *testing.T) {
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {},
		func(list []circular.Number) {},
		func(p packet.Packet) {},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 3 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint64(3), recv.statistics.Pkt)
	require.Equal(t, uint64(3), recv.statistics.PktBuf)
	require.Equal(t, uint64(0), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktBelated)

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(4), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(4 + 1)

	recv.Push(p)

	require.Equal(t, uint64(4), recv.statistics.Pkt)
	require.Equal(t, uint64(4), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktBelated)

	recv.Tick(10) // ACK period

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(3), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(3 + 1)

	recv.Push(p)

	require.Equal(t, uint64(5), recv.statistics.Pkt)
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(1), recv.statistics.PktBelated)
}

func TestRecvLate(t *testing.T) {
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {},
		func(list []circular.Number) {},
		func(p packet.Packet) {},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 3 {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint64(3), recv.statistics.Pkt)
	require.Equal(t, uint64(3), recv.statistics.PktBuf)
	require.Equal(t, uint64(0), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktBelated)
	require.Equal(t, uint64(0), recv.statistics.PktLate)

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(4), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(4 + 1)

	recv.Push(p)

	require.Equal(t, uint64(4), recv.statistics.Pkt)
	require.Equal(t, uint64(4), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktBelated)
	require.Equal(t, uint64(0), recv.statistics.PktLate)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(uint32(3), packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(3 + 1)

	recv.Push(p)

	require.Equal(t, uint64(5), recv.statistics.Pkt)
	require.Equal(t, uint64(5), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktBelated)
	require.Equal(t, uint64(1), recv.statistics.PktLate)
}

func TestRecvBelatedBelowACK(t *testing.T) {
	recv := mockLiveRecv(nil, nil, nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, retransmitted bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 100)
		p.Header().RetransmittedPacketFlag = retransmitted
		p.SetData([]byte("abcd"))

		recv.Push(p)
	}

	// 2 is missing and arrives out of order, filling the gap
	push(0, false)
	push(1, false)
	push(3, false)
	push(4, false)
	push(2, false)

	// The ACK moves past 2, nothing is delivered yet
	recv.Tick(10)
	require.Equal(t, uint32(4), recv.lastACKSequenceNumber.Val())
	require.Equal(t, uint64(5), recv.statistics.PktBuf)

	// The retransmission of 2 arrives below the ACK
	push(2, true)

	require.Equal(t, uint64(1), recv.statistics.PktBelated)
	require.Equal(t, uint64(4), recv.statistics.ByteBelated)
	require.Equal(t, uint64(0), recv.statistics.PktDrop)
	require.Equal(t, uint64(0), recv.statistics.ByteDrop)
	require.Equal(t, uint64(5), recv.statistics.PktBuf)
}

func TestRecvMsBuf(t *testing.T) {
	recv := mockLiveRecv(nil, nil, nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, dropped bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(100_000 + i*10_000)

		if dropped {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	require.Equal(t, uint64(0), recv.Stats().MsBuf)

	// A dropped packet only holds its place, it isn't taken into account
	push(0, true)
	require.Equal(t, uint64(0), recv.Stats().MsBuf)

	// A single packet has a timespan of 1ms
	push(1, false)
	require.Equal(t, uint64(1), recv.Stats().MsBuf)

	for i := uint32(2); i <= 5; i++ {
		push(i, false)
	}
	require.Equal(t, uint64(41), recv.Stats().MsBuf)

	// 6 is missing, the packets behind the gap are part of the timespan, the dropped 8 at the end isn't
	push(7, false)
	push(8, true)
	require.Equal(t, uint64(61), recv.Stats().MsBuf)

	// 0 to 3 are delivered, 4 to 8 are left
	recv.Tick(135_000)
	require.Equal(t, uint64(31), recv.Stats().MsBuf)

	// 4 and 5 are delivered, only 7 and the dropped 8 are left behind the gap
	recv.Tick(165_000)
	require.Equal(t, uint64(1), recv.Stats().MsBuf)

	// The buffer is empty
	recv.Tick(200_000)
	require.Equal(t, uint64(0), recv.Stats().PktBuf)
	require.Equal(t, 0, recv.packetList.Len())
	require.Equal(t, uint64(0), recv.Stats().MsBuf)

	// If the last packet is to be delivered before the first one, the timespan is 0
	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(9, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 300_000
	recv.Push(p)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(10, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 290_000
	recv.Push(p)

	require.Equal(t, uint64(0), recv.Stats().MsBuf)
}

func TestRecvLost(t *testing.T) {
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {},
		func(list []circular.Number) {},
		func(p packet.Packet) {},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := 1; i < 5; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint64(4), recv.statistics.Pkt)
	require.Equal(t, uint64(4), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktLost)

	for i := 7; i < 10; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(uint32(i), packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	require.Equal(t, uint64(7), recv.statistics.Pkt)
	require.Equal(t, uint64(7), recv.statistics.PktBuf)
	require.Equal(t, uint64(3), recv.statistics.PktLoss)
	require.Equal(t, uint64(0), recv.statistics.PktLost)

	recv.Tick(10) // ACK period

	require.Equal(t, uint64(7), recv.statistics.Pkt)
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
	require.Equal(t, uint64(3), recv.statistics.PktLoss)
	require.Equal(t, uint64(3), recv.statistics.PktLost)
}

func mockReorderRecv(maxTolerance uint32, nakList *[][]uint32) *receiver {
	return NewReceiver(ReceiveConfig{
		InitialSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		PeriodicACKInterval:   10,
		PeriodicNAKInterval:   20,
		ReorderTolerance:      maxTolerance,
		OnSendNAK: func(list []circular.Number) {
			l := []uint32{}
			for _, n := range list {
				l = append(l, n.Val())
			}
			*nakList = append(*nakList, l)
		},
	}).(*receiver)
}

func pushSeq(recv *receiver, i uint32, retransmitted bool) {
	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = uint64(i + 1_000_000)
	p.Header().RetransmittedPacketFlag = retransmitted

	recv.Push(p)
}

func TestRecvReorderTolerance(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	require.Equal(t, uint64(30), recv.Stats().PktReorderTolerance)

	// 5 arrives 10 packets late
	for i := uint32(0); i <= 15; i++ {
		if i == 5 {
			continue
		}
		pushSeq(recv, i, false)
	}
	pushSeq(recv, 5, false)

	// The gap is counted as loss right away, but no NAK is sent
	require.Equal(t, 0, len(nakList))
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	require.Equal(t, uint64(1), recv.statistics.PktLate)
	require.Equal(t, uint64(10), recv.statistics.PktReorderDistance)
	require.Equal(t, 0, len(recv.freshLoss))

	// The periodic NAK doesn't find a gap either
	recv.Tick(100)
	require.Equal(t, 0, len(nakList))
}

func TestRecvReorderToleranceExpired(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	// 20 is missing, it is reported after 30 more packets arrived
	for i := uint32(0); i <= 50; i++ {
		if i == 20 {
			continue
		}
		pushSeq(recv, i, false)
	}

	require.Equal(t, 0, len(nakList))

	pushSeq(recv, 51, false)

	require.Equal(t, [][]uint32{{20, 20}}, nakList)
	require.Equal(t, 0, len(recv.freshLoss))

	// It is reported only once
	pushSeq(recv, 52, false)
	require.Equal(t, 1, len(nakList))
}

func TestRecvReorderToleranceAdapts(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	// The tolerance decreases by one after 50 packets in order
	seq := uint32(0)
	for ; seq < 500; seq++ {
		pushSeq(recv, seq, false)
	}

	require.Equal(t, uint64(20), recv.Stats().PktReorderTolerance)

	reorder := func(distance uint32) {
		// The packet at seq is missing and arrives after distance more packets
		missing := seq
		for i := uint32(1); i <= distance; i++ {
			pushSeq(recv, missing+i, false)
		}
		pushSeq(recv, missing, false)
		seq += distance + 1
	}

	// A reordered original increases the tolerance
	reorder(25)
	require.Equal(t, uint64(25), recv.Stats().PktReorderTolerance)

	// But not beyond the max.
	reorder(40)
	require.Equal(t, uint64(30), recv.Stats().PktReorderTolerance)
	require.Equal(t, uint64(40), recv.Stats().PktReorderDistance)

	// A retransmission doesn't increase the tolerance
	for ; seq < 1000; seq++ {
		pushSeq(recv, seq, false)
	}
	tolerance := recv.Stats().PktReorderTolerance
	pushSeq(recv, seq+5, false)
	pushSeq(recv, seq+4, true)
	require.Equal(t, tolerance, recv.Stats().PktReorderTolerance)
	seq += 6

	// 10 reordered packets in a row that arrived early decrease the tolerance by one
	tolerance = recv.Stats().PktReorderTolerance
	for range 10 {
		reorder(1)
	}
	require.Equal(t, tolerance-1, recv.Stats().PktReorderTolerance)

	// Only the packets that arrived later than the tolerance at that time allowed have been
	// reported with a NAK, 500 (25 late, tolerance 20) and 526 (40 late, tolerance 25).
	require.Equal(t, [][]uint32{{500, 500}, {526, 526}}, nakList)
}

func TestRecvReorderToleranceDuplicate(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	seq := uint32(0)
	for ; seq < 40; seq++ {
		pushSeq(recv, seq, false)
	}

	// A retransmitted duplicate doesn't interrupt the packets in order
	pushSeq(recv, 20, true)

	for ; seq < 50; seq++ {
		pushSeq(recv, seq, false)
	}

	require.Equal(t, uint64(29), recv.Stats().PktReorderTolerance)

	for ; seq < 90; seq++ {
		pushSeq(recv, seq, false)
	}

	// An original duplicate does, as in libsrt
	pushSeq(recv, 70, false)

	for ; seq < 110; seq++ {
		pushSeq(recv, seq, false)
	}

	require.Equal(t, uint64(29), recv.Stats().PktReorderTolerance)

	for ; seq < 140; seq++ {
		pushSeq(recv, seq, false)
	}

	require.Equal(t, uint64(28), recv.Stats().PktReorderTolerance)
	require.Equal(t, uint64(2), recv.statistics.PktDuplicate)
	require.Equal(t, uint64(0), recv.statistics.PktDrop)
	require.Equal(t, 0, len(nakList))
}

func TestRecvReorderToleranceTLPKTDROP(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		recv.Push(p)
	}

	// 2 is missing
	push(0)
	push(1)
	push(3)
	push(4)

	// The delivery skips 2
	recv.Tick(10)
	require.Equal(t, 0, len(recv.freshLoss))

	// 2 is not reported later
	nakList = nakList[:0]
	for i := uint32(5); i < 50; i++ {
		push(i)
	}
	for _, l := range nakList {
		require.NotContains(t, l, uint32(2))
	}
}

func TestRecvFreshLossRanges(t *testing.T) {
	nakList := [][]uint32{}
	recv := mockReorderRecv(30, &nakList)

	n := func(i uint32) circular.Number { return circular.New(i, packet.MAX_SEQUENCENUMBER) }
	ranges := func() [][]uint32 {
		l := [][]uint32{}
		for _, f := range recv.freshLoss {
			l = append(l, []uint32{f.from.Val(), f.to.Val(), uint32(f.ttl)})
		}
		return l
	}

	recv.registerLoss(n(10), n(20), 0)
	recv.registerLoss(n(30), n(30), 0)

	// Split
	require.Equal(t, 30, recv.removeFreshLoss(n(15)))
	require.Equal(t, [][]uint32{{10, 14, 30}, {16, 20, 30}, {30, 30, 30}}, ranges())

	// Shrink and delete
	recv.removeFreshLoss(n(10))
	recv.removeFreshLoss(n(20))
	recv.removeFreshLoss(n(30))
	require.Equal(t, [][]uint32{{11, 14, 30}, {16, 19, 30}}, ranges())

	// Not in any range
	require.Equal(t, 0, recv.removeFreshLoss(n(15)))

	// Revoke up to 17
	recv.revokeFreshLoss(n(17))
	require.Equal(t, [][]uint32{{18, 19, 30}}, ranges())
}

func TestRecvReorderDistance(t *testing.T) {
	recv := mockLiveRecv(nil, nil, nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, retransmitted bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 100)
		p.Header().RetransmittedPacketFlag = retransmitted

		recv.Push(p)
	}

	// 3 and 20 are missing
	for i := uint32(0); i <= 25; i++ {
		if i == 3 || i == 20 {
			continue
		}
		push(i, false)
	}

	require.Equal(t, uint64(0), recv.Stats().PktReorderDistance)

	// The original of 3 arrives out of order
	push(3, false)
	require.Equal(t, uint64(22), recv.Stats().PktReorderDistance)

	// A retransmission doesn't count
	push(20, true)
	require.Equal(t, uint64(22), recv.Stats().PktReorderDistance)

	// A smaller distance doesn't decrease the value
	push(30, false)
	push(28, false)
	require.Equal(t, uint64(22), recv.Stats().PktReorderDistance)

	// PktLate counts all packets that filled a gap, original or retransmitted
	require.Equal(t, uint64(3), recv.statistics.PktLate)
}

func TestRecvReorderToleranceSequenceWrap(t *testing.T) {
	nakList := [][]uint32{}
	recv := NewReceiver(ReceiveConfig{
		InitialSequenceNumber: circular.New(packet.MAX_SEQUENCENUMBER-20, packet.MAX_SEQUENCENUMBER),
		PeriodicACKInterval:   10,
		PeriodicNAKInterval:   20,
		ReorderTolerance:      30,
		OnSendNAK: func(list []circular.Number) {
			l := []uint32{}
			for _, n := range list {
				l = append(l, n.Val())
			}
			nakList = append(nakList, l)
		},
	}).(*receiver)

	seq := func(i uint32) uint32 { return (packet.MAX_SEQUENCENUMBER - 20 + i) & packet.MAX_SEQUENCENUMBER }

	// Across the wrap of the sequence number: one packet arrives 10 packets late, one doesn't arrive at all
	for i := uint32(0); i <= 60; i++ {
		if i == 15 || i == 25 {
			continue
		}
		pushSeq(recv, seq(i), false)
		if i == 25 {
			continue
		}
		if i == 26 {
			pushSeq(recv, seq(15), false)
		}
	}

	require.Equal(t, uint64(2), recv.statistics.PktLoss)
	require.Equal(t, uint64(11), recv.statistics.PktReorderDistance)

	// Only the packet that never arrived is reported, after the reorder tolerance
	require.Equal(t, [][]uint32{{seq(25), seq(25)}}, nakList)

	// The ACK moves past the wrap and revokes nothing that is still pending
	recv.Tick(10)
	require.Equal(t, 0, len(recv.freshLoss))
}

func TestRecvPushDropped(t *testing.T) {
	numbers := []uint32{}
	nakList := [][]uint32{}
	recv := mockLiveRecv(
		nil,
		func(list []circular.Number) {
			l := []uint32{}
			for _, n := range list {
				l = append(l, n.Val())
			}
			nakList = append(nakList, l)
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := uint32(0); i < 5; i++ {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 1)

		if i == 2 {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	require.Equal(t, uint64(5), recv.statistics.Pkt)
	require.Equal(t, uint64(4), recv.statistics.PktBuf)
	require.Equal(t, uint64(4), recv.statistics.PktUnique)
	require.Equal(t, uint64(1), recv.statistics.PktDrop)
	require.Equal(t, uint64(0), recv.statistics.PktLoss)

	recv.Tick(10)

	require.Equal(t, []uint32{0, 1, 3, 4}, numbers)
	require.Equal(t, 0, len(nakList))
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
	require.Equal(t, uint64(1), recv.statistics.PktDrop)
	require.Equal(t, uint64(0), recv.statistics.PktLost)
	require.Equal(t, 0, len(recv.dropped))
}

func TestRecvPushDroppedFillsGap(t *testing.T) {
	numbers := []uint32{}
	nakList := [][]uint32{}
	recv := mockLiveRecv(
		nil,
		func(list []circular.Number) {
			l := []uint32{}
			for _, n := range list {
				l = append(l, n.Val())
			}
			nakList = append(nakList, l)
		},
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, dropped bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = uint64(i + 100)

		if dropped {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	push(0, false)
	push(2, false)

	require.Equal(t, [][]uint32{{1, 1}}, nakList)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)

	// The periodic NAK reports the missing packet
	nakList = nakList[:0]
	recv.Tick(30)
	require.Equal(t, [][]uint32{{1, 1}}, nakList)

	// The missing packet arrives as a retransmission, but it can't be decrypted
	push(1, true)

	// The periodic NAK doesn't report it anymore
	nakList = nakList[:0]
	recv.Tick(60)
	require.Equal(t, 0, len(nakList))

	// A retransmission of the dropped packet is ignored, it has already been acknowledged
	push(1, false)

	recv.Tick(200)

	require.Equal(t, []uint32{0, 2}, numbers)
	require.Equal(t, uint64(1), recv.statistics.PktLoss)
	// The placeholder is dropped, the retransmission below the ACK is belated
	require.Equal(t, uint64(1), recv.statistics.PktDrop)
	require.Equal(t, uint64(1), recv.statistics.PktBelated)
	require.Equal(t, uint64(0), recv.statistics.PktLost)
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
}

func TestRecvPushDroppedLateCopies(t *testing.T) {
	ack := uint32(0)
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			ack = seq.Val()
		},
		nil,
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, dropped bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = 1000

		if dropped {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	push(0, false)
	push(1, true)
	push(1, false) // A good copy doesn't bring the dropped packet back
	push(0, true)  // A bad copy doesn't drop a packet that has already been received
	push(2, false)

	recv.Tick(10)
	require.Equal(t, uint32(3), ack)

	push(1, true) // The same below the ACK

	recv.Tick(2000)
	require.Equal(t, []uint32{0, 2}, numbers)
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
	require.Equal(t, 0, recv.packetList.Len())
	require.Equal(t, 0, len(recv.dropped))
}

func TestRecvPushDroppedNextToSkippedGap(t *testing.T) {
	ack := uint32(0)
	numbers := []uint32{}
	recv := mockLiveRecv(
		func(seq circular.Number, light bool) {
			ack = seq.Val()
		},
		nil,
		func(p packet.Packet) {
			numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		},
	)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(i uint32, dropped bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(i, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = 1000

		if dropped {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	push(0, false)
	push(2, true) // 1 is missing and will be skipped

	recv.Tick(2000)
	recv.Tick(2010)
	require.Equal(t, uint32(3), ack)
	require.Equal(t, []uint32{0}, numbers)
	require.Equal(t, uint64(1), recv.statistics.PktLost)
	// As in libsrt, the skipped packet is counted as dropped, as is the placeholder
	require.Equal(t, uint64(2), recv.statistics.PktDrop)

	// The dropped packet is not counted as lost when the stream goes on
	push(3, false)

	recv.Tick(2020)
	recv.Tick(2030)
	require.Equal(t, []uint32{0, 3}, numbers)
	require.Equal(t, uint64(1), recv.statistics.PktLost)
	require.Equal(t, uint64(0), recv.statistics.PktBuf)
	require.Equal(t, 0, recv.packetList.Len())
	require.Equal(t, 0, len(recv.dropped))
}

// Sequence number bases for the receive buffer tests. The second one makes the buffer wrap around.
var bufferBases = []uint32{0, packet.MAX_SEQUENCENUMBER - 5}

const bufferTestPackets = 16

const (
	bufferDue    = 1             // PktTsbpdTime of a packet that is due at the first ACK
	bufferFuture = 1_000_000_000 // PktTsbpdTime of a packet that is never due in these tests
)

type bufferRecvLog struct {
	naks          [][]uint32
	discrepancies []uint32
	bufferFull    []uint32
	delivered     []uint32
}

func mockBufferRecv(base uint32, log *bufferRecvLog) *receiver {
	return NewReceiver(ReceiveConfig{
		InitialSequenceNumber: circular.New(base, packet.MAX_SEQUENCENUMBER),
		PeriodicACKInterval:   10,
		PeriodicNAKInterval:   20,
		BufferPackets:         bufferTestPackets,
		OnSendNAK: func(list []circular.Number) {
			log.naks = append(log.naks, nakValues(list))
		},
		OnDeliver: func(p packet.Packet) {
			log.delivered = append(log.delivered, p.Header().PacketSequenceNumber.Val())
		},
		OnSequenceDiscrepancy: func(seq circular.Number) {
			log.discrepancies = append(log.discrepancies, seq.Val())
		},
		OnBufferFull: func(seq circular.Number) {
			log.bufferFull = append(log.bufferFull, seq.Val())
		},
	}).(*receiver)
}

// bufferSeq returns the sequence number i packets after base
func bufferSeq(base, i uint32) circular.Number {
	return circular.New(base, packet.MAX_SEQUENCENUMBER).Add(i)
}

func bufferPacket(base, i uint32, tsbpdTime uint64) packet.Packet {
	p := packet.NewPacket(nil)
	p.Header().PacketSequenceNumber = bufferSeq(base, i)
	p.Header().PktTsbpdTime = tsbpdTime
	p.SetData([]byte{byte(i)})

	return p
}

func TestRecvBufferDefaultSize(t *testing.T) {
	recv := NewReceiver(ReceiveConfig{}).(*receiver)
	require.Equal(t, uint32(8192), recv.bufferPackets)
}

func TestRecvBufferFull(t *testing.T) {
	// A packet with a timestamp far in the future blocks the delivery of all packets behind it. The
	// buffer holds one packet less than its size and drops the others, the connection stays open.
	for _, base := range bufferBases {
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		recv.Push(bufferPacket(base, 0, bufferFuture))
		for i := uint32(1); i < bufferTestPackets+10; i++ {
			recv.Push(bufferPacket(base, i, bufferDue))
		}

		require.Equal(t, bufferTestPackets-1, recv.packetList.Len())
		require.Equal(t, uint64(bufferTestPackets-1), recv.statistics.PktBuf)
		require.Equal(t, uint64(bufferTestPackets-1), recv.statistics.ByteBuf)
		require.Equal(t, uint64(bufferTestPackets+10), recv.statistics.Pkt)
		require.Equal(t, bufferSeq(base, bufferTestPackets-2), recv.maxSeenSequenceNumber)

		// The packets that don't fit are counted as dropped
		require.Equal(t, uint64(11), recv.statistics.PktDrop)
		require.Equal(t, uint64(11), recv.statistics.ByteDrop)
		require.Equal(t, uint64(11), recv.statistics.PktBufferFull)
		require.Len(t, log.bufferFull, 11)
		require.Equal(t, bufferSeq(base, bufferTestPackets-1).Val(), log.bufferFull[0])

		recv.Tick(10)

		require.Equal(t, bufferSeq(base, bufferTestPackets-2), recv.lastACKSequenceNumber)
		require.Empty(t, log.delivered)

		recv.Push(bufferPacket(base, bufferTestPackets-1, bufferDue))

		require.Equal(t, bufferTestPackets-1, recv.packetList.Len())
		require.Equal(t, uint64(12), recv.statistics.PktBufferFull)
		require.Empty(t, log.naks)
		require.Empty(t, log.discrepancies)
	}
}

func TestRecvBufferFullOfDropped(t *testing.T) {
	// Packets that can't be decrypted only hold their place, but they are bound by the buffer as well.
	// Otherwise a peer could make the buffer grow without the key.
	for _, base := range bufferBases {
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		for i := uint32(0); i < bufferTestPackets+5; i++ {
			recv.PushDropped(bufferPacket(base, i, bufferFuture))
		}

		require.Equal(t, bufferTestPackets-1, recv.packetList.Len())
		require.Len(t, recv.dropped, bufferTestPackets-1)
		// The placeholders, and the 6 packets that don't fit
		require.Equal(t, uint64(bufferTestPackets-1+6), recv.statistics.PktDrop)
		require.Equal(t, uint64(6), recv.statistics.PktBufferFull)
		require.Equal(t, uint64(0), recv.statistics.PktBuf)
		require.Equal(t, bufferSeq(base, bufferTestPackets-2), recv.maxSeenSequenceNumber)

		// The placeholders take up the buffer for regular packets too
		recv.Push(bufferPacket(base, bufferTestPackets-1, bufferFuture))

		require.Equal(t, bufferTestPackets-1, recv.packetList.Len())
		require.Equal(t, uint64(7), recv.statistics.PktBufferFull)
		require.Empty(t, log.discrepancies)
	}
}

func TestRecvBufferBoundary(t *testing.T) {
	for _, base := range bufferBases {
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		// The last slot of the buffer, the gap before it is reported
		recv.Push(bufferPacket(base, bufferTestPackets-2, bufferFuture))

		require.Equal(t, 1, recv.packetList.Len())
		require.Equal(t, bufferSeq(base, bufferTestPackets-2), recv.maxSeenSequenceNumber)
		require.Equal(t, [][]uint32{{bufferSeq(base, 0).Val(), bufferSeq(base, bufferTestPackets-3).Val()}}, log.naks)
		require.Equal(t, uint64(bufferTestPackets-2), recv.statistics.PktLoss)

		// One past the last slot, it neither moves maxSeen nor registers a loss
		recv.Push(bufferPacket(base, bufferTestPackets-1, bufferFuture))

		require.Equal(t, 1, recv.packetList.Len())
		require.Equal(t, bufferSeq(base, bufferTestPackets-2), recv.maxSeenSequenceNumber)
		require.Len(t, log.naks, 1)
		require.Equal(t, uint64(bufferTestPackets-2), recv.statistics.PktLoss)
		require.Equal(t, uint64(1), recv.statistics.PktBufferFull)
		require.Equal(t, []uint32{bufferSeq(base, bufferTestPackets-1).Val()}, log.bufferFull)
		require.Empty(t, log.discrepancies)
	}
}

func TestRecvBufferSequenceDiscrepancy(t *testing.T) {
	for _, base := range bufferBases {
		// A packet past the end of the empty buffer
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		recv.Push(bufferPacket(base, bufferTestPackets-1, bufferFuture))

		require.Equal(t, []uint32{bufferSeq(base, bufferTestPackets-1).Val()}, log.discrepancies)
		require.Equal(t, 0, recv.packetList.Len())
		require.Equal(t, bufferSeq(base, 0).Dec(), recv.maxSeenSequenceNumber)
		require.Empty(t, log.naks)
		require.Equal(t, uint64(0), recv.statistics.PktLoss)

		// The packet is dropped, so it's counted as well
		require.Equal(t, uint64(1), recv.statistics.PktDrop)
		require.Equal(t, uint64(1), recv.statistics.PktBufferFull)
		require.Equal(t, []uint32{bufferSeq(base, bufferTestPackets-1).Val()}, log.bufferFull)

		// Not if the buffer holds a packet
		log = bufferRecvLog{}
		recv = mockBufferRecv(base, &log)

		recv.Push(bufferPacket(base, 0, bufferFuture))
		recv.Push(bufferPacket(base, bufferTestPackets, bufferFuture))

		require.Empty(t, log.discrepancies)
		require.Equal(t, 1, recv.packetList.Len())

		// After all packets are delivered, the buffer starts after the last delivered packet
		log = bufferRecvLog{}
		recv = mockBufferRecv(base, &log)

		for i := uint32(0); i < 3; i++ {
			recv.Push(bufferPacket(base, i, bufferDue))
		}

		recv.Tick(10)

		require.Len(t, log.delivered, 3)
		require.Equal(t, 0, recv.packetList.Len())

		recv.Push(bufferPacket(base, 2+bufferTestPackets, bufferFuture))

		require.Equal(t, []uint32{bufferSeq(base, 2+bufferTestPackets).Val()}, log.discrepancies)
	}
}

func TestRecvBufferStats(t *testing.T) {
	for _, base := range bufferBases {
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		// One slot always stays free
		stats := recv.Stats()
		require.Equal(t, uint64(bufferTestPackets-1), stats.PktBufSize)
		require.Equal(t, uint64(bufferTestPackets-1), stats.PktAvailBuf)

		// Acknowledged packets that haven't been delivered yet aren't available, as in libsrt
		for i := uint32(0); i < 5; i++ {
			recv.Push(bufferPacket(base, i, bufferFuture))
		}
		recv.Tick(10)

		require.Equal(t, bufferSeq(base, 4), recv.lastACKSequenceNumber)
		require.Equal(t, uint64(bufferTestPackets-1-5), recv.Stats().PktAvailBuf)

		// Neither are packets behind a gap, which can't be acknowledged yet, as in libsrt
		recv.Push(bufferPacket(base, 7, bufferFuture))
		recv.Tick(20)

		require.Equal(t, bufferSeq(base, 4), recv.lastACKSequenceNumber)
		require.Equal(t, uint64(bufferTestPackets-1-5), recv.Stats().PktAvailBuf)

		// Delivered packets free their place
		log = bufferRecvLog{}
		recv = mockBufferRecv(base, &log)

		for i := uint32(0); i < 3; i++ {
			recv.Push(bufferPacket(base, i, bufferDue))
		}
		recv.Tick(10)

		require.Len(t, log.delivered, 3)
		require.Equal(t, uint64(bufferTestPackets-1), recv.Stats().PktAvailBuf)
	}
}

func TestRecvBufferDropRequestDoesNotMoveStart(t *testing.T) {
	// As in libsrt's live mode, a DROPREQ doesn't touch the buffer. A packet past the end of the empty
	// buffer is still a sequence discrepancy, even if the ACK moved past the dropped packets.
	for _, base := range bufferBases {
		log := bufferRecvLog{}
		recv := mockBufferRecv(base, &log)

		recv.Drop(bufferSeq(base, 0), bufferSeq(base, 9))
		recv.Tick(10)

		require.Equal(t, bufferSeq(base, 9), recv.lastACKSequenceNumber)
		require.Equal(t, bufferSeq(base, 0).Dec(), recv.lastDeliveredSequenceNumber)

		recv.Push(bufferPacket(base, bufferTestPackets, bufferFuture))

		require.Equal(t, []uint32{bufferSeq(base, bufferTestPackets).Val()}, log.discrepancies)
		require.Equal(t, 0, recv.packetList.Len())
	}
}

func TestRecvDropCounting(t *testing.T) {
	// As in libsrt, PktDrop counts the packets that aren't delivered: skipped, undecryptable, or not fitting into
	// the receive buffer. Belated packets and duplicates are counted on their own.
	numbers := []uint32{}
	recv := mockLiveRecv(nil, nil, func(p packet.Packet) {
		numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
	})

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	push := func(seq uint32, pktTsbpdTime uint64, dropped bool) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = pktTsbpdTime
		p.SetData(make([]byte, 100))

		if dropped {
			recv.PushDropped(p)
		} else {
			recv.Push(p)
		}
	}

	// 2 doesn't arrive in time and is skipped
	push(0, 10, false)
	push(1, 10, false)
	push(3, 10, false)
	recv.Tick(20)

	require.Equal(t, []uint32{0, 1, 3}, numbers)
	require.Equal(t, uint64(1), recv.statistics.PktLost)
	require.Equal(t, uint64(1), recv.statistics.PktDrop)
	require.NotZero(t, recv.statistics.ByteDrop) // estimated from the average payload size

	// A belated packet isn't dropped
	push(2, 10, false)

	require.Equal(t, uint64(1), recv.statistics.PktBelated)
	require.Equal(t, uint64(1), recv.statistics.PktDrop)

	// Neither is a duplicate
	push(10, 1000, false)
	push(10, 1000, false)

	require.Equal(t, uint64(1), recv.statistics.PktDuplicate)
	require.Equal(t, uint64(100), recv.statistics.ByteDuplicate)
	require.Equal(t, uint64(1), recv.statistics.PktDrop)

	// An undecryptable packet is dropped
	push(11, 1000, true)

	require.Equal(t, uint64(2), recv.statistics.PktDrop)

	// A packet that doesn't fit into the receive buffer is dropped
	push(3+congestion.DefaultBufferPackets, 1000, false)

	require.Equal(t, uint64(1), recv.statistics.PktBufferFull)
	require.Equal(t, uint64(3), recv.statistics.PktDrop)
}

func TestRecvAvgBelatedTime(t *testing.T) {
	now := uint64(0)
	recv := NewReceiver(ReceiveConfig{
		InitialSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		PeriodicACKInterval:   10,
		PeriodicNAKInterval:   20,
		Now:                   func() uint64 { return now },
	}).(*receiver)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")
	push := func(seq uint32, pktTsbpdTime uint64) {
		p := packet.NewPacket(addr)
		p.Header().PacketSequenceNumber = circular.New(seq, packet.MAX_SEQUENCENUMBER)
		p.Header().PktTsbpdTime = pktTsbpdTime
		recv.Push(p)
	}

	for seq := range uint32(3) {
		push(seq, 10)
	}
	recv.Tick(20)
	require.Equal(t, circular.New(2, packet.MAX_SEQUENCENUMBER), recv.lastDeliveredSequenceNumber)

	// The first belated packet is taken as is
	now = 50
	push(1, 10)
	require.Equal(t, 40.0, recv.Stats().UsAvgBelatedTime)

	// Later ones with a factor of 0.2, as in libsrt
	now = 150
	push(2, 10)
	require.Equal(t, 60.0, recv.Stats().UsAvgBelatedTime)

	// A packet below the ACK whose time to play hasn't come yet isn't late
	push(3, 1000)
	push(4, 1000)
	recv.Tick(40)
	require.Equal(t, circular.New(4, packet.MAX_SEQUENCENUMBER), recv.lastACKSequenceNumber)

	now = 200
	push(3, 1000)
	require.Equal(t, 48.0, recv.Stats().UsAvgBelatedTime)
	require.Equal(t, uint64(3), recv.Stats().PktBelated)
}

func TestRecvAvgBelatedTimeWithoutNow(t *testing.T) {
	// Without Now, the time of the last Tick is used
	recv := mockLiveRecv(nil, nil, nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")
	p := packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(0, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 10
	recv.Push(p)
	recv.Tick(500)

	p = packet.NewPacket(addr)
	p.Header().PacketSequenceNumber = circular.New(0, packet.MAX_SEQUENCENUMBER)
	p.Header().PktTsbpdTime = 10
	recv.Push(p)

	require.Equal(t, 490.0, recv.Stats().UsAvgBelatedTime)
}
