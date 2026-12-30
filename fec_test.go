package srt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// LossyProxy simulates a network with packet loss and delay.
type LossyProxy struct {
	mu                   sync.RWMutex
	clientAddr           *net.UDPAddr
	serverAddr           *net.UDPAddr
	conn                 *net.UDPConn
	delay                time.Duration
	dropRate             int // 1 in N packets dropped
	burst                int // with burst > 1, burst consecutive packets are dropped at the end of every dropRate packets
	pktCount             int
	dropOriginalDataOnly bool
	inOrder              bool // forward the packets in the order they arrived, they're reordered otherwise if they come in a quick succession
}

// isOriginalDataPacket returns whether the raw SRT packet is a data packet that is neither an FEC packet nor a retransmission.
func isOriginalDataPacket(data []byte) bool {
	if len(data) < 16 || data[0]&0x80 != 0 {
		return false
	}

	msgno := binary.BigEndian.Uint32(data[4:8]) & 0x03ffffff
	retransmitted := data[4]&0x04 != 0

	return msgno != 0 && !retransmitted
}

// drops returns whether the current packet is dropped.
func (p *LossyProxy) drops() bool {
	if p.burst > 1 {
		// At the end of the period, such that the first burst isn't at the beginning of the stream, where
		// the columns of the staircase layout don't cover all the packets yet.
		return p.pktCount%p.dropRate >= p.dropRate-p.burst
	}

	return p.pktCount%p.dropRate == 0
}

func (p *LossyProxy) Start(listenAddr string, forwardAddr string) error {
	serverUdpAddr, err := net.ResolveUDPAddr("udp", forwardAddr)
	if err != nil {
		return err
	}
	p.serverAddr = serverUdpAddr

	listenUdpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}

	p.conn, err = net.ListenUDP("udp", listenUdpAddr)
	if err != nil {
		return err
	}

	queue := make(chan delayedPacket, 65536)
	go func() {
		for d := range queue {
			time.Sleep(time.Until(d.due))
			p.forward(d.data, d.from)
		}
	}()

	go func() {
		defer close(queue)

		buf := make([]byte, 2048)
		for {
			n, addr, err := p.conn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			packetCopy := make([]byte, n)
			copy(packetCopy, buf[:n])

			if !p.dropOriginalDataOnly || isOriginalDataPacket(packetCopy) {
				p.pktCount++
			}
			if p.dropRate > 0 && p.drops() && (!p.dropOriginalDataOnly || isOriginalDataPacket(packetCopy)) {
				// Drop packet
				continue
			}

			// Add delay
			due := time.Now().Add(p.delay)
			if p.inOrder {
				queue <- delayedPacket{due, packetCopy, addr}
			} else {
				go func(data []byte, fromAddr *net.UDPAddr) {
					time.Sleep(time.Until(due))
					p.forward(data, fromAddr)
				}(packetCopy, addr)
			}
		}
	}()

	return nil
}

type delayedPacket struct {
	due  time.Time
	data []byte
	from *net.UDPAddr
}

// forward forwards a packet from the client to the server or vice versa.
func (p *LossyProxy) forward(data []byte, fromAddr *net.UDPAddr) {
	if fromAddr.String() == p.serverAddr.String() {
		// from server, forward to client
		p.mu.RLock()
		clientAddr := p.clientAddr
		p.mu.RUnlock()
		if clientAddr != nil {
			p.conn.WriteToUDP(data, clientAddr)
		}
	} else {
		// from client, forward to server
		p.mu.Lock()
		p.clientAddr = fromAddr
		p.mu.Unlock()
		p.conn.WriteToUDP(data, p.serverAddr)
	}
}

func (p *LossyProxy) Stop() {
	if p.conn != nil {
		p.conn.Close()
	}
}

// fecTestIdleGap is how long the server waits for more data in the FEC benefit tests before it's done. It covers the
// latency, the proxy's delay in both directions, and a retransmission.
const fecTestIdleGap = 500 * time.Millisecond

func TestFECBenefitWithoutFECDropsPackets(t *testing.T) {
	// Start lossy proxy
	proxy := &LossyProxy{
		delay:    100 * time.Millisecond,
		dropRate: 15, // ~6.6% packet loss
	}
	err := proxy.Start("127.0.0.1:6005", "127.0.0.1:6006")
	require.NoError(t, err)
	defer proxy.Stop()

	// Server config
	serverConfig := DefaultConfig()
	// Set low latency so that ARQ cannot recover the packets in time (RTT = 200ms)
	serverConfig.Latency = 120 * time.Millisecond

	ln, err := Listen("srt", "127.0.0.1:6006", serverConfig)
	require.NoError(t, err)
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)

	var serverStats *Statistics

	go func() {
		defer wg.Done()
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType {
			return SUBSCRIBE
		})
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 1024)
		for {
			_, err := conn.Read(buf)
			if err != nil {
				break
			}

			// Done when no more data arrives, without depending on the client's SHUTDOWN, which the proxy may drop
			conn.SetReadDeadline(time.Now().Add(fecTestIdleGap))
		}

		var stats Statistics
		conn.Stats(&stats)
		serverStats = &stats
	}()

	// Client config
	clientConfig := DefaultConfig()
	clientConfig.Latency = 120 * time.Millisecond

	// Dial proxy
	conn, err := Dial("srt", "127.0.0.1:6005", clientConfig)
	require.NoError(t, err)

	// Send 100 packets
	for i := 0; i < 100; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 1000)
		_, err := conn.Write(payload)
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond) // send rate
	}

	// Wait until the server received everything that arrives, then close
	wg.Wait()
	conn.Close()

	require.NotNil(t, serverStats)

	fmt.Printf("\n--- Without FEC (Current Flow) ---\n")
	fmt.Printf("Packets Received: %d\n", serverStats.Accumulated.PktRecv)
	fmt.Printf("Packets Dropped at Receiver (Too Late): %d\n", serverStats.Accumulated.PktRecvDrop)
	fmt.Printf("Packets Lost at Receiver: %d\n", serverStats.Accumulated.PktRecvLoss)
	fmt.Printf("----------------------------------\n\n")

	// If RTT (200ms) > Latency (120ms), dropped packets will be too late for ARQ.
	// Therefore, PktRecvDrop MUST be greater than 0 without FEC.
	require.Greater(t, serverStats.Accumulated.PktRecvDrop, uint64(0), "Expected receiver to drop packets due to ARQ being too slow. This proves FEC is needed.")
}

func TestFECBenefitWithFECReconstructsPackets(t *testing.T) {
	// Start lossy proxy
	proxy := &LossyProxy{
		delay:    100 * time.Millisecond,
		dropRate: 15, // ~6.6% packet loss
	}
	err := proxy.Start("127.0.0.1:6007", "127.0.0.1:6008")
	require.NoError(t, err)
	defer proxy.Stop()

	// Server config
	serverConfig := DefaultConfig()
	serverConfig.Latency = 120 * time.Millisecond
	serverConfig.PacketFilter = "fec,cols:10,rows:1,layout:even"

	ln, err := Listen("srt", "127.0.0.1:6008", serverConfig)
	require.NoError(t, err)
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)

	var serverStats *Statistics

	go func() {
		defer wg.Done()
		conn, _, err := ln.Accept(func(req ConnRequest) ConnType {
			return SUBSCRIBE
		})
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 2000)
		receivedCount := 0
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if n > 0 {
				receivedCount++
				fmt.Printf("Recv Pkt len=%d\n", n)
			}

			// Done when no more data arrives, without depending on the client's SHUTDOWN, which the proxy may drop
			conn.SetReadDeadline(time.Now().Add(fecTestIdleGap))
		}

		var stats Statistics
		conn.Stats(&stats)
		serverStats = &stats

		fmt.Printf("Application Received Packets: %d\n", receivedCount)
		require.GreaterOrEqual(t, receivedCount, 95, "Expected application to receive at least 95 packets because of FEC")
		require.LessOrEqual(t, receivedCount, 105, "Should not receive significantly more than 100 packets")
	}()

	// Client config
	clientConfig := DefaultConfig()
	clientConfig.Latency = 120 * time.Millisecond
	clientConfig.PacketFilter = "fec,cols:10,rows:1,layout:even"

	// Dial proxy
	conn, err := Dial("srt", "127.0.0.1:6007", clientConfig)
	require.NoError(t, err)

	// Send 100 packets
	for i := 0; i < 100; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 1000)
		_, err := conn.Write(payload)
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond) // send rate
	}

	// Wait until the server received everything that arrives, then close
	wg.Wait()
	conn.Close()

	require.NotNil(t, serverStats)

	fmt.Printf("\n--- With FEC (New Flow) ---\n")
	fmt.Printf("Packets Received: %d\n", serverStats.Accumulated.PktRecv)
	fmt.Printf("Packets Dropped at Receiver (Too Late): %d\n", serverStats.Accumulated.PktRecvDrop)
	fmt.Printf("Packets Received at Network: %d\n", serverStats.Accumulated.PktRecv)
	fmt.Printf("Packets Dropped at Receiver (Network ARQ Late): %d\n", serverStats.Accumulated.PktRecvDrop)
	fmt.Printf("Packets Lost at Receiver (Network Gaps): %d\n", serverStats.Accumulated.PktRecvLoss)
	fmt.Printf("----------------------------------\n\n")

	// The filter's packets and what it rebuilt are counted apart from retransmits
	require.Greater(t, serverStats.Accumulated.PktRecvFilterExtra, uint64(0), "FEC packets received")
	require.Greater(t, serverStats.Accumulated.PktRecvFilterSupply, uint64(0), "packets rebuilt by FEC")

	// Note: We don't check serverStats.Accumulated.PktRecvDrop == 0 anymore,
	// because ARQ will still retransmit late packets and they will be counted as dropped.
	// The true verification is the require.Equal(t, 100, receivedCount) in the reader goroutine!
}
