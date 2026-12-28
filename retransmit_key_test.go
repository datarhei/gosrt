package srt

import (
	"bytes"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// encryptMemPair gives both connections of a newMemPair the same key, as after the handshake of a caller with a
// passphrase. It must be called before any data is written.
func encryptMemPair(t *testing.T, client, server *srtConn) {
	t.Helper()

	clientCrypto, err := crypto.New(16)
	require.NoError(t, err)
	serverCrypto, err := crypto.New(16)
	require.NoError(t, err)

	// Only the key in use is exchanged in the handshake
	km := &packet.CIFKeyMaterialExtension{}
	require.NoError(t, clientCrypto.MarshalKM(km, client.config.Passphrase, packet.EvenKeyEncrypted))
	require.NoError(t, serverCrypto.UnmarshalKM(km, server.config.Passphrase))

	for c, cr := range map[*srtConn]crypto.Crypto{client: clientCrypto, server: serverCrypto} {
		c.cryptoLock.Lock()
		c.crypto = cr
		c.keyBaseEncryption = packet.EvenKeyEncrypted
		c.cryptoLock.Unlock()
	}
}

// Packets that are lost right before a key switch, and only arrive as retransmissions after it, must still be
// decrypted with the key they have been encrypted with (#189).
func TestRetransmitAfterKeySwitch(t *testing.T) {
	const (
		refreshRate = 64
		preAnnounce = 8
		lost        = 3 // the last packets before the key switch

		// The keys are switched after 64 packets, and the next key is announced 56 packets later. The receiver
		// has the previous key until then.
		packets = 100
	)

	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Passphrase = "foobarfoobar"
		cfg.KMRefreshRate = refreshRate
		cfg.KMPreAnnounce = preAnnounce
		cfg.Latency = time.Second // enough time for the retransmissions

		client, server, link := newMemPair(t, cfg)
		encryptMemPair(t, client, server)

		first := client.initialPacketSequenceNumber.Val()

		var mu sync.Mutex
		switched := false                              // whether a packet with the new key has been sent
		resent := map[uint32]packet.PacketEncryption{} // the key flags of the retransmissions that arrive

		link.Drop(func(p packet.Packet) bool {
			header := p.Header()
			if header.IsControlPacket {
				return false
			}

			mu.Lock()
			defer mu.Unlock()

			seq := header.PacketSequenceNumber.Val()

			if !header.RetransmittedPacketFlag {
				switched = switched || header.KeyBaseEncryptionFlag == packet.OddKeyEncrypted
				return seq >= first+refreshRate-lost && seq < first+refreshRate
			}

			// The receiver requests the packets again until they arrive
			if !switched {
				return true
			}

			resent[seq] = header.KeyBaseEncryptionFlag
			return false
		})

		data := make([]byte, packets*int(cfg.PayloadSize))
		for i := range data {
			data[i] = byte(i ^ i>>8 ^ i>>16)
		}

		received := newRecvBuffer(len(data))
		go func() {
			buf := make([]byte, cfg.PayloadSize)
			for {
				n, err := server.Read(buf)
				if err != nil {
					return
				}
				received.Write(buf[:n])
			}
		}()

		n, err := client.Write(data)
		require.NoError(t, err)
		require.Equal(t, len(data), n)

		if !waitOrFail(t, received.Done(), 10*time.Second, "the reader didn't receive all the data") {
			return
		}

		got := []byte(received.String())
		require.Len(t, got, len(data))
		for i := range packets {
			from, to := i*int(cfg.PayloadSize), (i+1)*int(cfg.PayloadSize)
			require.True(t, bytes.Equal(data[from:to], got[from:to]), "packet %d differs from what has been written", i)
		}

		// The test only proves something if the packets arrived as retransmissions after the switch
		mu.Lock()
		defer mu.Unlock()

		require.Equal(t, map[uint32]packet.PacketEncryption{
			first + refreshRate - 3: packet.EvenKeyEncrypted,
			first + refreshRate - 2: packet.EvenKeyEncrypted,
			first + refreshRate - 1: packet.EvenKeyEncrypted,
		}, resent)
	})
}

// As in libsrt, only new packets count towards the key refresh. A retransmission must neither move the countdowns
// nor do again what the last new packet did when it moved them: announce a key, switch the keys, or generate a new
// one (#189).
func TestRetransmitKeepsKeyRefresh(t *testing.T) {
	const (
		refreshRate = 64
		preAnnounce = 8
	)

	for _, test := range []struct {
		name                 string
		preAnnounceCountdown uint64
		refreshCountdown     uint64
		confirmed            bool
	}{
		{"between two refreshes", 22, 30, false},
		{"before the next key is announced", 1, preAnnounce + 1, false},
		{"before the keys are switched", 1, 1, true},
		{"before a new key is generated", refreshRate - 2*preAnnounce + 1, refreshRate - preAnnounce + 1, false},
		{"after a new key has been generated", refreshRate - 2*preAnnounce, refreshRate - preAnnounce, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Passphrase = "foobarfoobar"
			cfg.KMRefreshRate = refreshRate
			cfg.KMPreAnnounce = preAnnounce

			cr, err := crypto.New(16)
			require.NoError(t, err)

			// The key stream tells whether the other key has been replaced
			otherKey := func() []byte {
				stream := make([]byte, 16)
				require.NoError(t, cr.EncryptOrDecryptPayload(stream, packet.OddKeyEncrypted, 0))
				return stream
			}
			key := otherKey()

			sent := []packet.Packet{}
			c := &srtConn{
				config:                 cfg,
				start:                  time.Now(),
				crypto:                 cr,
				keyBaseEncryption:      packet.EvenKeyEncrypted,
				kmPreAnnounceCountdown: test.preAnnounceCountdown,
				kmRefreshCountdown:     test.refreshCountdown,
				kmConfirmed:            test.confirmed,
				onSend:                 func(p packet.Packet) { sent = append(sent, p) },
				logger:                 NewLogger(nil),
			}

			// It has been encrypted before the last key switch
			payload := []byte("encrypted with the odd key")
			p := packet.NewPacket(nil)
			p.Header().PacketSequenceNumber = circular.New(1000, packet.MAX_SEQUENCENUMBER)
			p.Header().MessageNumber = 1
			p.Header().RetransmittedPacketFlag = true
			p.Header().KeyBaseEncryptionFlag = packet.OddKeyEncrypted
			p.SetData(slices.Clone(payload))

			c.pop(p)

			require.Equal(t, test.preAnnounceCountdown, c.kmPreAnnounceCountdown)
			require.Equal(t, test.refreshCountdown, c.kmRefreshCountdown)
			require.Equal(t, packet.EvenKeyEncrypted, c.keyBaseEncryption)
			require.Equal(t, test.confirmed, c.kmConfirmed)
			require.Equal(t, key, otherKey(), "the other key has been replaced")

			// Only the packet itself is sent, as it was
			require.Equal(t, []packet.Packet{p}, sent)
			require.Equal(t, packet.OddKeyEncrypted, p.Header().KeyBaseEncryptionFlag)
			require.Equal(t, payload, p.Data())
		})
	}
}
