package srt

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// dialFakeListener dials a fake listener that answers the handshakes as answerHandshake does, with induction
// changing its induction response and conclusion its conclusion response.
func dialFakeListener(t *testing.T, config Config, induction, conclusion func(cif *packet.CIFHandshake)) (Conn, error) {
	t.Helper()

	ln, err := net.ListenPacket("udp", "127.0.0.1:6003")
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		answerHandshake(t, ln, func(cif *packet.CIFHandshake) []*packet.CIFHandshake {
			if cif.HandshakeType == packet.HSTYPE_INDUCTION && induction != nil {
				induction(cif)
			} else if cif.HandshakeType == packet.HSTYPE_CONCLUSION && conclusion != nil {
				conclusion(cif)
			}
			return nil
		})
		close(done)
	}()
	defer func() {
		ln.Close()
		<-done
	}()

	return Dial("srt", "127.0.0.1:6003", config)
}

func TestDialHandshakeResponses(t *testing.T) {
	tests := []struct {
		name       string
		config     func(c *Config)
		induction  func(cif *packet.CIFHandshake)
		conclusion func(cif *packet.CIFHandshake)
		err        string
		rejection  RejectionReason // 0 if the error isn't a rejection
	}{
		{
			name:      "unsupported handshake version",
			induction: func(cif *packet.CIFHandshake) { cif.Version = 6 },
			err:       "peer responded with unsupported handshake version (6)",
		},
		{
			name:      "wrong magic number",
			induction: func(cif *packet.CIFHandshake) { cif.ExtensionField = 0x1234 },
			err:       "peer sent the wrong magic number",
		},
		{
			name:      "rejection",
			induction: func(cif *packet.CIFHandshake) { cif.HandshakeType = packet.HandshakeType(REJ_RESOURCE) },
			err:       "connection rejected: REJECT (1003)",
			rejection: REJ_RESOURCE,
		},
		{
			name:      "unsupported handshake type",
			induction: func(cif *packet.CIFHandshake) { cif.HandshakeType = packet.HSTYPE_AGREEMENT },
			err:       "unsupported handshake: AGREEMENT",
		},
		{
			name: "missing handshake extension",
			conclusion: func(cif *packet.CIFHandshake) {
				cif.HasHS = false
				cif.SRTHS = nil
			},
			err: "missing handshake extension",
		},
		{
			name:       "peer version too old",
			conclusion: func(cif *packet.CIFHandshake) { cif.SRTHS.SRTVersion = 0x010200 },
			err:        "peer SRT version is not sufficient",
		},
		{
			name:       "missing flag",
			conclusion: func(cif *packet.CIFHandshake) { cif.SRTHS.SRTFlags.TLPKTDROP = false },
			err:        "peer doesn't agree on SRT flags",
		},
		{
			name:       "stream mode",
			conclusion: func(cif *packet.CIFHandshake) { cif.SRTHS.SRTFlags.STREAM = true },
			err:        "peer doesn't support live streaming",
		},
		{
			name:   "incompatible packet filter",
			config: func(c *Config) { c.PacketFilter = "fec,cols:10" },
			conclusion: func(cif *packet.CIFHandshake) {
				cif.HasFilter = true
				cif.PacketFilter = "fec,cols:5"
			},
			err: `incompatible packet filter (local "fec,cols:10", peer "fec,cols:5")`,
		},
		{
			// libsrt with AES-GCM (since 1.5.2) answers a key with AES-CTR with this error
			name:   "another cipher mode",
			config: func(c *Config) { c.Passphrase = "foobarfoobar" },
			conclusion: func(cif *packet.CIFHandshake) {
				cif.SRTKM = &packet.CIFKeyMaterialExtension{Error: packet.KM_BADCRYPTOMODE}
			},
			err: "the peer uses another cipher mode",
		},
		{
			// Without a passphrase, a response with key material means that the peer encrypts
			name: "peer encrypts without a passphrase",
			conclusion: func(cif *packet.CIFHandshake) {
				cr, err := crypto.New(16)
				require.NoError(t, err)

				cif.HasKM = true
				cif.SRTKM = &packet.CIFKeyMaterialExtension{}
				require.NoError(t, cr.MarshalKM(cif.SRTKM, "foobarfoobar", packet.EvenKeyEncrypted))
			},
			err: "the peer encrypts, but no passphrase is set",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			if tc.config != nil {
				tc.config(&config)
			}

			conn, err := dialFakeListener(t, config, tc.induction, tc.conclusion)
			if err == nil {
				conn.Close()
			}

			require.ErrorContains(t, err, tc.err)

			var rejection *RejectionError
			if tc.rejection == 0 {
				require.False(t, errors.As(err, &rejection), "unexpected rejection")
			} else {
				require.ErrorAs(t, err, &rejection)
				require.Equal(t, tc.rejection, rejection.Reason)
			}
		})
	}
}

func TestDialWithoutAgreedPacketFilter(t *testing.T) {
	// A listener that doesn't answer with a packet filter doesn't want one, the connection continues without
	config := DefaultConfig()
	config.PacketFilter = "fec,cols:10"
	config.Logger = NewLogger([]string{"handshake:recv:filter"})

	conn, err := dialFakeListener(t, config, nil, func(cif *packet.CIFHandshake) {
		cif.HasFilter = false
		cif.PacketFilter = ""
	})
	require.NoError(t, err)
	defer conn.Close()

	require.Contains(t, collectLogs(config.Logger), `handshake:recv:filter: peer didn't agree on packet filter "fec,cols:10". Continuing without packet filter`)
	require.Nil(t, conn.(*dialer).conn.fecGen)
}

func TestDialUsesKeyLengthOfListener(t *testing.T) {
	// If the listener advertises a block cipher family and key size in the induction response, the dialer uses
	// it instead of PBKeylen
	for encryptionField, keyLength := range map[uint16]uint16{2: 16, 3: 24, 4: 32} {
		config := DefaultConfig()
		config.Passphrase = "foobarfoobar"
		config.PBKeylen = 16

		var requested uint16
		conn, err := dialFakeListener(t, config, func(cif *packet.CIFHandshake) {
			cif.EncryptionField = encryptionField
		}, func(cif *packet.CIFHandshake) {
			requested = cif.SRTKM.KLen
		})
		require.NoError(t, err)
		conn.Close()

		require.Equal(t, keyLength, requested, "encryption field %d", encryptionField)
	}
}

func TestDialInvalidArguments(t *testing.T) {
	var ctx context.Context

	_, err := DialWithContext(ctx, "srt", "127.0.0.1:6003", DefaultConfig())
	require.EqualError(t, err, "context must not be nil")

	_, err = Dial("udp", "127.0.0.1:6003", DefaultConfig())
	require.EqualError(t, err, "the network must be 'srt'")

	config := DefaultConfig()
	config.FC = 1
	_, err = Dial("srt", "127.0.0.1:6003", config)
	require.ErrorContains(t, err, "invalid config: config: FC must be at least 32")

	_, err = Dial("srt", "127.0.0.1:99999", DefaultConfig())
	require.ErrorContains(t, err, "failed dialing")
}
