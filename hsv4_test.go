package srt

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/datarhei/gosrt/circular"
	"github.com/datarhei/gosrt/crypto"
	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// hsv4Requests counts the HSv4 handshake extension and key material requests a connection sends.
type hsv4Requests struct {
	hs atomic.Int32
	km atomic.Int32
}

// newHSv4Conn returns an encrypted HSv4 connection, as it is after the handshake. It must be called in a synctest
// bubble.
func newHSv4Conn(t *testing.T, config Config, isCaller bool, requests *hsv4Requests) *srtConn {
	cr, err := crypto.New(16)
	require.NoError(t, err)

	return newHSv4ConnWith(t, config, isCaller, cr, func(p packet.Packet) {
		if !p.Header().IsControlPacket || p.Header().ControlType != packet.CTRLTYPE_USER || requests == nil {
			return
		}
		switch p.Header().SubType {
		case packet.EXTTYPE_HSREQ:
			requests.hs.Add(1)
		case packet.EXTTYPE_KMREQ:
			requests.km.Add(1)
		}
	})
}

// newHSv4ConnWith returns an HSv4 connection with the given crypto (nil for none, as before the key material
// request) that passes the packets it sends to onSend. It must be called in a synctest bubble.
func newHSv4ConnWith(t *testing.T, config Config, isCaller bool, cr crypto.Crypto, onSend func(p packet.Packet)) *srtConn {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6000}

	keyBaseEncryption := packet.EvenKeyEncrypted
	if cr == nil {
		keyBaseEncryption = packet.UnencryptedPacket
	}

	logger := config.Logger
	if logger == nil {
		logger = NewLogger(nil)
	}

	c := newSRTConn(srtConnConfig{
		version:                     4,
		isCaller:                    isCaller,
		localAddr:                   addr,
		remoteAddr:                  addr,
		config:                      config,
		start:                       time.Now(),
		socketId:                    1,
		peerSocketId:                2,
		tsbpdDelay:                  uint64((120 * time.Millisecond).Microseconds()),
		peerTsbpdDelay:              uint64((120 * time.Millisecond).Microseconds()),
		initialPacketSequenceNumber: circular.New(0, packet.MAX_SEQUENCENUMBER),
		crypto:                      cr,
		keyBaseEncryption:           keyBaseEncryption,
		onSend:                      onSend,
		logger:                      logger,
	})
	t.Cleanup(func() { c.Close() })

	return c
}

// hsv4Response returns a control packet with the given extension message.
func hsv4Response(t *testing.T, subType packet.CtrlSubType, cif packet.CIF) packet.Packet {
	p := packet.NewPacket(nil)
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_USER
	p.Header().SubType = subType

	var data bytes.Buffer
	require.NoError(t, cif.Marshal(&data))
	p.SetData(data.Bytes())

	return p
}

// hsv4HSResponse returns a valid HSRSP.
func hsv4HSResponse(t *testing.T) packet.Packet {
	return hsv4Response(t, packet.EXTTYPE_HSRSP, &packet.CIFHandshakeExtension{
		SRTVersion: 0x010203,
		SRTFlags: packet.CIFHandshakeExtensionFlags{
			TSBPDRCV:    true,
			CRYPT:       true,
			TLPKTDROP:   true,
			PERIODICNAK: true,
			REXMITFLG:   true,
		},
		SendTSBPDDelay: 120,
	})
}

// hsv4KMResponse returns the KMRSP that echoes the key material of c.
func hsv4KMResponse(t *testing.T, c *srtConn) packet.Packet {
	km := &packet.CIFKeyMaterialExtension{}
	require.NoError(t, c.sendCrypto.MarshalKM(km, c.config.Passphrase, packet.EvenKeyEncrypted))

	return hsv4Response(t, packet.EXTTYPE_KMRSP, km)
}

// hsv4KMError returns a KMRSP that reports the given error.
func hsv4KMError(kmError uint32) packet.Packet {
	p := packet.NewPacket(nil)
	p.Header().IsControlPacket = true
	p.Header().ControlType = packet.CTRLTYPE_USER
	p.Header().SubType = packet.EXTTYPE_KMRSP

	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], kmError)
	p.SetData(data[:])

	return p
}

func hsv4Config(enforced bool) Config {
	config := DefaultConfig()
	config.Passphrase = "foobarfoobar"
	config.EnforcedEncryption = enforced

	return config
}

func TestHSv4RequestsAreRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		requests := &hsv4Requests{}
		c := newHSv4Conn(t, hsv4Config(true), true, requests)

		// The requests are repeated until the peer responds
		time.Sleep(3*hsv4RequestInterval + hsv4RequestInterval/2)
		synctest.Wait()
		require.Equal(t, int32(3), requests.hs.Load())
		require.Equal(t, int32(3), requests.km.Load())

		c.handlePacket(hsv4HSResponse(t))
		c.handlePacket(hsv4KMResponse(t, c))

		time.Sleep(4 * hsv4RequestInterval)
		synctest.Wait()
		require.Equal(t, int32(3), requests.hs.Load())
		require.Equal(t, int32(3), requests.km.Load())
		require.NoError(t, c.CloseReason())
	})
}

func TestHSv4KeyMaterialTimeout(t *testing.T) {
	t.Run("enforced", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newHSv4Conn(t, hsv4Config(true), true, nil)

			// As in libsrt, without a response within the connection timeout, the connection is closed
			time.Sleep(c.config.ConnectionTimeout + hsv4RequestInterval)
			synctest.Wait()
			require.ErrorIs(t, c.CloseReason(), ErrKeyMaterial)
			require.ErrorContains(t, c.CloseReason(), "no response to the key material request")
		})
	})

	t.Run("not enforced", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			requests := &hsv4Requests{}
			c := newHSv4Conn(t, hsv4Config(false), true, requests)

			// The requests stop after the connection timeout, the connection stays open
			time.Sleep(c.config.ConnectionTimeout + hsv4RequestInterval)
			synctest.Wait()
			sent := requests.km.Load()

			time.Sleep(2 * hsv4RequestInterval)
			synctest.Wait()
			require.Equal(t, sent, requests.km.Load())
			require.NoError(t, c.CloseReason())
		})
	})
}

func TestHSv4KMErrorNotEnforced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newHSv4Conn(t, hsv4Config(false), true, nil)

		// Without enforced encryption, a failed key exchange is only reported
		c.handlePacket(hsv4KMError(packet.KM_BADSECRET))
		synctest.Wait()
		require.NoError(t, c.CloseReason())
	})
}

func TestHSv4ListenerIgnoresResponses(t *testing.T) {
	// A listener doesn't send requests. A response from the peer must not crash it.
	synctest.Test(t, func(t *testing.T) {
		c := newHSv4Conn(t, hsv4Config(true), false, nil)

		c.handlePacket(hsv4HSResponse(t))
		c.handlePacket(hsv4KMResponse(t, c))
		synctest.Wait()
		require.NoError(t, c.CloseReason())
	})
}
