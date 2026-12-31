package srt

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

func keyStatistics(c *srtConn) (sentKM, invalid, undecrypt uint64) {
	c.statisticsLock.RLock()
	defer c.statisticsLock.RUnlock()

	return c.statistics.pktSentKM, c.statistics.pktRecvInvalid, c.statistics.pktRecvUndecrypt
}

// The peer sends the same request again if it didn't get the response. It's answered again, as libsrt (#216).
func TestRepeatedKeyMaterialRequestIsAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caller, err := crypto.New(24)
		require.NoError(t, err)

		km := &packet.CIFKeyMaterialExtension{}
		require.NoError(t, caller.MarshalKM(km, "foobarfoobar", packet.EvenKeyEncrypted))

		sent := &hsv4Sent{}
		c := newHSv4ConnWith(t, hsv4Config(true), false, nil, sent.onSend(t))

		c.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		c.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		synctest.Wait()

		sent.lock.Lock()
		defer sent.lock.Unlock()
		require.Len(t, sent.kmrsp, 2)
		require.Equal(t, uint64(0), invalidPackets(c))
	})
}

// A request for the key in use replaces the receive key, as libsrt, e.g. when a relay forwards the key material of
// another sender (#216). It doesn't change the key the connection sends with.
func TestKeyMaterialRequestForKeyInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Passphrase = "foobarfoobar"

		client, server, _ := newMemPair(t, cfg)
		encryptMemPair(t, client, server)

		// The key of another sender, for the even key that is in use
		other, err := crypto.New(16)
		require.NoError(t, err)

		km := &packet.CIFKeyMaterialExtension{}
		require.NoError(t, other.MarshalKM(km, cfg.Passphrase, packet.EvenKeyEncrypted))

		sentKM, _, _ := keyStatistics(server)

		server.handlePacket(hsv4Response(t, packet.EXTTYPE_KMREQ, km))
		synctest.Wait()

		// It's answered and not invalid
		nowSentKM, invalid, _ := keyStatistics(server)
		require.Equal(t, sentKM+1, nowSentKM)
		require.Equal(t, uint64(0), invalid)

		// The server decrypts what the other sender encrypts
		data := []byte("Hello World!")
		require.NoError(t, other.EncryptOrDecryptPayload(data, packet.EvenKeyEncrypted, 42))

		server.cryptoLock.Lock()
		require.NoError(t, server.recvCrypto.EncryptOrDecryptPayload(data, packet.EvenKeyEncrypted, 42))
		server.cryptoLock.Unlock()
		require.Equal(t, "Hello World!", string(data))

		// and still sends with its own key, which the client has
		received := newRecvBuffer(len("Hello World!"))
		go func() {
			buf := make([]byte, cfg.PayloadSize)
			for {
				n, err := client.Read(buf)
				if err != nil {
					return
				}
				received.Write(buf[:n])
			}
		}()

		_, err = server.Write([]byte("Hello World!"))
		require.NoError(t, err)

		if !waitOrFail(t, received.Done(), 5*time.Second, "the client didn't receive the data") {
			return
		}
		require.Equal(t, "Hello World!", received.String())
	})
}

// Both sides send and refresh their keys on their own schedule. A refresh of the peer must not change the keys
// a connection sends with, and its own refresh not the keys it receives with.
func TestKeyRefreshInBothDirections(t *testing.T) {
	const packets = 400 // more than 5 refreshes in each direction

	synctest.Test(t, func(t *testing.T) {
		clientCfg := DefaultConfig()
		clientCfg.Passphrase = "foobarfoobar"
		clientCfg.KMRefreshRate = 64
		clientCfg.KMPreAnnounce = 8

		// Another refresh rate, so that the keys are switched at other times than the client's
		serverCfg := clientCfg
		serverCfg.KMRefreshRate = 50
		serverCfg.KMPreAnnounce = 10

		client, server, _ := newMemPairWith(t, clientCfg, serverCfg)
		encryptMemPair(t, client, server)

		payload := int(clientCfg.PayloadSize)

		type direction struct {
			name     string
			from, to *srtConn
			data     []byte
			received *recvBuffer
		}

		directions := []*direction{
			{name: "client to server", from: client, to: server},
			{name: "server to client", from: server, to: client},
		}

		for n, d := range directions {
			d.data = make([]byte, packets*payload)
			for i := range d.data {
				d.data[i] = byte(i ^ i>>8 ^ n)
			}
			d.received = newRecvBuffer(len(d.data))

			go func() {
				buf := make([]byte, payload)
				for {
					m, err := d.to.Read(buf)
					if err != nil {
						return
					}
					d.received.Write(buf[:m])
				}
			}()

			go func() {
				// Packet by packet at a live rate, so that the refreshes of both directions interleave
				for i := 0; i < len(d.data); i += payload {
					if _, err := d.from.Write(d.data[i : i+payload]); err != nil {
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}

		for _, d := range directions {
			if !waitOrFail(t, d.received.Done(), 10*time.Second, d.name+": not all the data arrived") {
				return
			}
			require.True(t, bytes.Equal(d.data, []byte(d.received.String())), d.name+": the data is corrupted")

			_, _, undecrypt := keyStatistics(d.to)
			require.Equal(t, uint64(0), undecrypt, d.name)
		}
	})
}
