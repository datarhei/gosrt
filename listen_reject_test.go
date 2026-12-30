package srt

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// sendHandshake sends a handshake from conn and returns the handshake that the listener responds with, or nil if
// it doesn't respond within 500 ms. If patch isn't nil, it's applied to the marshaled packet before sending.
func sendHandshake(t *testing.T, conn net.Conn, cif *packet.CIFHandshake, patch func(data []byte)) *packet.CIFHandshake {
	t.Helper()

	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.MarshalCIF(cif)

	var buf bytes.Buffer
	require.NoError(t, p.Marshal(&buf))
	if patch != nil {
		patch(buf.Bytes())
	}
	_, err := conn.Write(buf.Bytes())
	require.NoError(t, err)

	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	data := make([]byte, MAX_MSS_SIZE)
	n, err := conn.Read(data)
	if os.IsTimeout(err) {
		return nil
	}
	require.NoError(t, err)

	p, err = packet.NewPacketFromData(conn.RemoteAddr(), data[:n])
	require.NoError(t, err)

	response := &packet.CIFHandshake{}
	require.NoError(t, p.UnmarshalCIF(response))

	return response
}

// conclusionRequest returns a valid HSv5 conclusion request after an induction from conn.
func conclusionRequest(t *testing.T, conn net.Conn) *packet.CIFHandshake {
	t.Helper()

	induction := &packet.CIFHandshake{
		IsRequest:                   true,
		Version:                     4,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(10000, packet.MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     MAX_MSS_SIZE,
		MaxFlowWindowSize:           25600,
		HandshakeType:               packet.HSTYPE_INDUCTION,
		SRTSocketId:                 55555,
	}
	induction.PeerIP.FromNetAddr(conn.LocalAddr())

	response := sendHandshake(t, conn, induction, nil)
	require.NotNil(t, response, "no induction response")

	conclusion := *induction
	conclusion.Version = 5
	conclusion.ExtensionField = response.ExtensionField
	conclusion.HandshakeType = packet.HSTYPE_CONCLUSION
	conclusion.SynCookie = response.SynCookie
	conclusion.HasHS = true
	conclusion.SRTHS = &packet.CIFHandshakeExtension{
		SRTVersion: SRT_VERSION,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDSND:    true,
			TSBPDRCV:    true,
			CRYPT:       true,
			TLPKTDROP:   true,
			PERIODICNAK: true,
			REXMITFLG:   true,
		},
		RecvTSBPDDelay: 120,
		SendTSBPDDelay: 120,
	}

	return &conclusion
}

func TestListenRejections(t *testing.T) {
	tests := []struct {
		name      string
		config    func(c *Config)
		modify    func(cif *packet.CIFHandshake)
		patch     func(data []byte) // applied to the marshaled packet
		rejection RejectionReason   // 0 if the listener doesn't respond
		log       string
	}{
		{
			name:      "invalid SYN cookie",
			modify:    func(cif *packet.CIFHandshake) { cif.SynCookie++ },
			rejection: REJ_ROGUE,
			log:       "invalid SYN cookie",
		},
		{
			name:      "MTU too big",
			modify:    func(cif *packet.CIFHandshake) { cif.MaxTransmissionUnitSize = MAX_MSS_SIZE + 1 },
			rejection: REJ_ROGUE,
			log:       "MTU is too big (1501 bytes)",
		},
		{
			// An HSv4 handshake is always marshaled with the type 2, so the extension field (bytes 6 and 7 of the
			// handshake, after the 16 bytes of the SRT header) is changed in the marshaled packet
			name:      "HSv4 with an invalid type",
			modify:    func(cif *packet.CIFHandshake) { cif.Version = 4 },
			patch:     func(data []byte) { binary.BigEndian.PutUint16(data[16+6:], 1) },
			rejection: REJ_ROGUE,
			log:       "invalid type, expecting a value of 2 (UDT_DGRAM)",
		},
		{
			name: "missing handshake extension",
			modify: func(cif *packet.CIFHandshake) {
				cif.HasHS = false
				cif.SRTHS = nil
			},
			rejection: REJ_ROGUE,
			log:       "missing handshake extension",
		},
		{
			name:      "peer version too old",
			modify:    func(cif *packet.CIFHandshake) { cif.SRTHS.SRTVersion = 0x010200 },
			rejection: REJ_VERSION,
			log:       "peer version insufficient (0x010200), expecting at least 0x010401",
		},
		{
			name:      "missing flag",
			modify:    func(cif *packet.CIFHandshake) { cif.SRTHS.SRTFlags.TLPKTDROP = false },
			rejection: REJ_ROGUE,
			log:       "not all required flags are set",
		},
		{
			name:      "stream mode",
			modify:    func(cif *packet.CIFHandshake) { cif.SRTHS.SRTFlags.STREAM = true },
			rejection: REJ_MESSAGEAPI,
			log:       "only live streaming is supported",
		},
		{
			name: "file congestion control",
			modify: func(cif *packet.CIFHandshake) {
				cif.HasCongestionCtl = true
				cif.CongestionCtl = "file"
			},
			rejection: REJ_CONGESTION,
			log:       "only live congestion control is supported",
		},
		{
			name:   "incompatible packet filter",
			config: func(c *Config) { c.PacketFilter = "fec,cols:10" },
			modify: func(cif *packet.CIFHandshake) {
				cif.SRTHS.SRTFlags.PACKET_FILTER = true
				cif.HasFilter = true
				cif.PacketFilter = "fec,cols:5"
			},
			rejection: REJ_FILTER,
			log:       `incompatible packet filter (local "fec,cols:10", peer "fec,cols:5")`,
		},
		{
			name: "unsupported packet filter of the peer",
			modify: func(cif *packet.CIFHandshake) {
				cif.SRTHS.SRTFlags.PACKET_FILTER = true
				cif.HasFilter = true
				cif.PacketFilter = "fec,cols:300,rows:5"
			},
			rejection: REJ_FILTER,
			log:       `incompatible packet filter (local "", peer "fec,cols:300,rows:5")`,
		},
		{
			name:      "unsupported handshake version",
			modify:    func(cif *packet.CIFHandshake) { cif.Version = 6 },
			rejection: REJ_ROGUE,
			log:       "only HSv4 and HSv5 are supported (got HSv6)",
		},
		{
			name:   "rejection from the caller",
			modify: func(cif *packet.CIFHandshake) { cif.HandshakeType = packet.HandshakeType(REJ_PEER) },
			log:    "connection rejected: REJECT",
		},
		{
			name:   "unsupported handshake type",
			modify: func(cif *packet.CIFHandshake) { cif.HandshakeType = packet.HSTYPE_WAVEHAND },
			log:    "unsupported handshake: WAVEHAND",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			config.Logger = NewLogger([]string{"handshake:recv:error"})
			if tc.config != nil {
				tc.config(&config)
			}

			ln, err := Listen("srt", "127.0.0.1:6003", config)
			require.NoError(t, err)

			requests, stop := countConnRequests(ln)
			defer func() {
				stop()
				require.Equal(t, 0, <-requests, "a connection request has been created")
			}()

			conn, err := net.Dial("udp", "127.0.0.1:6003")
			require.NoError(t, err)
			defer conn.Close()

			conclusion := conclusionRequest(t, conn)
			tc.modify(conclusion)

			response := sendHandshake(t, conn, conclusion, tc.patch)
			if tc.rejection == 0 {
				require.Nil(t, response, "unexpected response")
			} else {
				require.NotNil(t, response, "no response")
				require.Equal(t, packet.HandshakeType(tc.rejection), response.HandshakeType)
			}

			found := false
			for _, message := range collectLogs(config.Logger) {
				if strings.Contains(message, tc.log) {
					found = true
				}
			}
			require.True(t, found, "missing log message %q", tc.log)
		})
	}
}

func TestListenIgnoresUnparsableHandshake(t *testing.T) {
	config := DefaultConfig()
	config.Logger = NewLogger([]string{"handshake:recv:error"})

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)

	requests, stop := countConnRequests(ln)
	defer func() {
		stop()
		require.Equal(t, 0, <-requests)
	}()

	conn, err := net.Dial("udp", "127.0.0.1:6003")
	require.NoError(t, err)
	defer conn.Close()

	// A handshake packet that is too short for a handshake is dropped without a response
	p := packet.NewPacket(conn.RemoteAddr())
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_HANDSHAKE
	p.SetData(make([]byte, 10))

	var buf bytes.Buffer
	require.NoError(t, p.Marshal(&buf))
	_, err = conn.Write(buf.Bytes())
	require.NoError(t, err)

	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = conn.Read(make([]byte, MAX_MSS_SIZE))
	require.True(t, os.IsTimeout(err), "unexpected response")

	require.NotEmpty(t, collectLogs(config.Logger))
}
