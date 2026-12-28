package live

import (
	"net"
	"testing"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func mockLiveSend(onDeliver func(p packet.Packet)) *sender {
	send := NewSender(SendConfig{
		InitialSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		DropThreshold:         10,
		OnDeliver:             onDeliver,
	})

	return send.(*sender)
}

func TestSendSequence(t *testing.T) {
	numbers := []uint32{}
	send := mockLiveSend(func(p packet.Packet) {
		numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
	})

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	send.Tick(5)

	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, numbers)

	send.Tick(10)

	require.Exactly(t, []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, numbers)
}

func TestSendLossListACK(t *testing.T) {
	send := mockLiveSend(nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	send.Tick(10)

	require.Equal(t, 10, send.lossList.Len())

	for i := range 10 {
		send.ACK(circular.New(uint32(i+1), packet.MAX_SEQUENCENUMBER))
		require.Equal(t, 10-(i+1), send.lossList.Len())
	}
}

func TestSendRetransmit(t *testing.T) {
	numbers := []uint32{}
	nRetransmit := 0
	send := mockLiveSend(func(p packet.Packet) {
		numbers = append(numbers, p.Header().PacketSequenceNumber.Val())
		if p.Header().RetransmittedPacketFlag {
			nRetransmit++
		}
	})

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	send.Tick(10)

	require.Equal(t, 0, nRetransmit)

	send.NAK([]circular.Number{
		circular.New(2, packet.MAX_SEQUENCENUMBER),
		circular.New(2, packet.MAX_SEQUENCENUMBER),
	})

	require.Equal(t, 1, nRetransmit)

	send.NAK([]circular.Number{
		circular.New(5, packet.MAX_SEQUENCENUMBER),
		circular.New(7, packet.MAX_SEQUENCENUMBER),
	})

	require.Equal(t, 4, nRetransmit)
}

func TestSendRetransmitOldestFirst(t *testing.T) {
	retransmitted := []uint32{}
	send := mockLiveSend(func(p packet.Packet) {
		if p.Header().RetransmittedPacketFlag {
			retransmitted = append(retransmitted, p.Header().PacketSequenceNumber.Val())
		}
	})

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	send.Tick(10)

	send.NAK([]circular.Number{
		circular.New(2, packet.MAX_SEQUENCENUMBER),
		circular.New(2, packet.MAX_SEQUENCENUMBER),
		circular.New(5, packet.MAX_SEQUENCENUMBER),
		circular.New(7, packet.MAX_SEQUENCENUMBER),
	})

	require.Exactly(t, []uint32{2, 5, 6, 7}, retransmitted)
}

func TestSendDrop(t *testing.T) {
	send := mockLiveSend(nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	send.Tick(10)

	require.Equal(t, 10, send.lossList.Len())

	send.Tick(20)

	require.Equal(t, 0, send.lossList.Len())
}

func TestSendLossAndDropCounting(t *testing.T) {
	// As in libsrt, a loss is counted when the receiver reports it (NAK), and a packet that is too late is counted
	// as dropped, not as lost
	send := mockLiveSend(nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 3 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)
		p.SetData(make([]byte, 100))

		send.Push(p)
	}

	send.Tick(5)

	// The receiver reports packet 1 as lost
	send.NAK([]circular.Number{
		circular.New(1, packet.MAX_SEQUENCENUMBER),
		circular.New(1, packet.MAX_SEQUENCENUMBER),
	})

	stats := send.Stats()
	require.Equal(t, uint64(1), stats.PktLoss)
	require.Equal(t, uint64(100), stats.ByteLoss)
	require.Equal(t, uint64(1), stats.PktRetrans)
	require.Equal(t, uint64(0), stats.PktDrop)

	// None of them is acknowledged in time
	send.Tick(20)

	stats = send.Stats()
	require.Equal(t, uint64(3), stats.PktDrop)
	require.Equal(t, uint64(300), stats.ByteDrop)
	require.Equal(t, uint64(0), stats.PktDropUnsent) // they all have been sent
	require.Equal(t, uint64(1), stats.PktLoss)
	require.Equal(t, uint64(100), stats.ByteLoss)
}

func TestSendFlush(t *testing.T) {
	send := mockLiveSend(nil)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)

		send.Push(p)
	}

	require.Exactly(t, 10, send.packetList.Len())
	require.Exactly(t, 0, send.lossList.Len())

	send.Tick(5)

	require.Exactly(t, 5, send.packetList.Len())
	require.Exactly(t, 5, send.lossList.Len())

	send.Flush()

	require.Exactly(t, 0, send.packetList.Len())
	require.Exactly(t, 0, send.lossList.Len())
}

func mockFlowWindowSend(window uint32, sent *[]uint32) *sender {
	return NewSender(SendConfig{
		InitialSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		DropThreshold:         100,
		FlowWindow:            window,
		OnDeliver: func(p packet.Packet) {
			*sent = append(*sent, p.Header().PacketSequenceNumber.Val())
		},
	}).(*sender)
}

func pushFlowWindowPackets(send *sender, n int, pktTsbpdTime uint64) {
	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")

	for range n {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = pktTsbpdTime

		send.Push(p)
	}
}

func TestSendFlowWindow(t *testing.T) {
	sent := []uint32{}
	send := mockFlowWindowSend(3, &sent)
	seq := func(n uint32) circular.Number { return circular.New(n, packet.MAX_SEQUENCENUMBER) }

	pushFlowWindowPackets(send, 6, 1)

	// Only as many packets as the receiver has room for are sent
	send.Tick(1)
	require.Exactly(t, []uint32{0, 1, 2}, sent)
	require.Equal(t, uint64(3), send.Stats().PktFlightSize)
	require.Equal(t, uint64(3), send.Stats().PktFlowWindow)

	// A light ACK shrinks the window by the acknowledged packets, they take up room in the receiver's buffer
	send.ACK(seq(2))
	send.Tick(2)
	require.Exactly(t, []uint32{0, 1, 2}, sent)
	require.Equal(t, uint64(1), send.Stats().PktFlightSize)
	require.Equal(t, uint64(1), send.Stats().PktFlowWindow)

	// A full ACK reports the room in the receiver's buffer
	send.FlowWindow(seq(2), 3)
	send.Tick(3)
	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, sent)
	require.Equal(t, uint64(3), send.Stats().PktFlightSize)

	// An older ACK is ignored
	send.FlowWindow(seq(1), 100)
	send.Tick(4)
	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, sent)

	// The flow window from the handshake is the maximum
	send.FlowWindow(seq(2), 100)
	send.Tick(5)
	require.Exactly(t, []uint32{0, 1, 2, 3, 4}, sent)
	require.Equal(t, uint64(100), send.Stats().PktFlowWindow)
}

func TestSendFlowWindowRetransmission(t *testing.T) {
	sent := []uint32{}
	send := mockFlowWindowSend(2, &sent)
	seq := func(n uint32) circular.Number { return circular.New(n, packet.MAX_SEQUENCENUMBER) }

	pushFlowWindowPackets(send, 4, 1)

	send.Tick(1)
	require.Exactly(t, []uint32{0, 1}, sent)

	// Retransmissions aren't held back by a full window
	send.NAK([]circular.Number{seq(0), seq(0)})
	require.Exactly(t, []uint32{0, 1, 0}, sent)
}

func TestSendFlowWindowDropsTooLate(t *testing.T) {
	sent := []uint32{}
	send := mockFlowWindowSend(1, &sent)

	pushFlowWindowPackets(send, 3, 1)

	send.Tick(1)
	require.Exactly(t, []uint32{0}, sent)
	require.Equal(t, uint64(3), send.Stats().PktBuf)

	// The sent packet and the packets that have been held back are dropped when they're too late
	send.Tick(101)
	require.Exactly(t, []uint32{0}, sent)

	stats := send.Stats()
	require.Equal(t, uint64(3), stats.PktDrop)
	require.Equal(t, uint64(2), stats.PktDropUnsent) // the packets that have been held back
	require.Equal(t, uint64(0), stats.PktLoss)
	require.Equal(t, uint64(0), stats.PktBuf)
	require.Equal(t, uint64(0), stats.ByteBuf)
	require.Equal(t, 0, send.packetList.Len())
	require.Equal(t, 0, send.lossList.Len())
}

func TestSendFlowWindowUnlimited(t *testing.T) {
	sent := []uint32{}
	send := mockFlowWindowSend(0, &sent)

	pushFlowWindowPackets(send, 100, 1)

	send.Tick(1)
	require.Len(t, sent, 100)
	require.Equal(t, uint64(100), send.Stats().PktFlightSize)
	require.Equal(t, uint64(0), send.Stats().PktFlowWindow)
}

// dropRequestSend returns a sender that records the drop requests and the retransmissions it sends.
func dropRequestSend(initial uint32, requests *[][2]uint32, retransmitted *[]uint32) *sender {
	send := NewSender(SendConfig{
		InitialSequenceNumber: circular.New(initial, packet.MAX_SEQUENCENUMBER),
		DropThreshold:         10,
		OnDeliver: func(p packet.Packet) {
			if p.Header().RetransmittedPacketFlag {
				*retransmitted = append(*retransmitted, p.Header().PacketSequenceNumber.Val())
			}
		},
		OnSendDropRequest: func(first, last circular.Number) {
			*requests = append(*requests, [2]uint32{first.Val(), last.Val()})
		},
	})

	return send.(*sender)
}

func nak(first, last uint32) []circular.Number {
	return []circular.Number{circular.New(first, packet.MAX_SEQUENCENUMBER), circular.New(last, packet.MAX_SEQUENCENUMBER)}
}

func TestSendDropRequest(t *testing.T) {
	// As libsrt, the sender answers a NAK for packets that it doesn't have anymore with a drop request
	requests, retransmitted := [][2]uint32{}, []uint32{}
	send := dropRequestSend(0, &requests, &retransmitted)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")
	for i := range 10 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)
		send.Push(p)
	}

	send.Tick(10)
	send.ACK(circular.New(5, packet.MAX_SEQUENCENUMBER))

	// Acknowledged packets
	send.NAK(nak(2, 2))
	require.Equal(t, [][2]uint32{{2, 2}}, requests)
	require.Empty(t, retransmitted)

	// A range across the oldest packet that the sender still holds: the rest is retransmitted
	requests, retransmitted = requests[:0], retransmitted[:0]
	send.NAK(nak(3, 6))
	require.Equal(t, [][2]uint32{{3, 4}}, requests)
	require.ElementsMatch(t, []uint32{5, 6}, retransmitted)

	// Packets that haven't been sent are not requested by a valid NAK
	requests, retransmitted = requests[:0], retransmitted[:0]
	send.NAK(nak(12, 12))
	require.Empty(t, requests)
	require.Empty(t, retransmitted)

	// Packets that have been dropped as too late
	send.Tick(100)
	require.Equal(t, uint64(5), send.Stats().PktDrop)

	send.NAK(nak(7, 8))
	require.Equal(t, [][2]uint32{{7, 8}}, requests)
	require.Empty(t, retransmitted)
}

func TestSendDropRequestWrap(t *testing.T) {
	// The sequence numbers wrap around after 2 packets
	requests, retransmitted := [][2]uint32{}, []uint32{}
	send := dropRequestSend(packet.MAX_SEQUENCENUMBER-1, &requests, &retransmitted)

	addr, _ := net.ResolveIPAddr("ip", "127.0.0.1")
	for i := range 6 {
		p := packet.NewPacket(addr)
		p.Header().PktTsbpdTime = uint64(i + 1)
		send.Push(p)
	}

	send.Tick(10)
	send.ACK(circular.New(1, packet.MAX_SEQUENCENUMBER))

	send.NAK(nak(packet.MAX_SEQUENCENUMBER, 2))
	require.Equal(t, [][2]uint32{{packet.MAX_SEQUENCENUMBER, 0}}, requests)
	require.ElementsMatch(t, []uint32{1, 2}, retransmitted)
}
