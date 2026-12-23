package packet

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/datarhei/gosrt/circular"
	srtnet "github.com/datarhei/gosrt/net"
	"github.com/stretchr/testify/require"
)

func TestHandshakeV4(t *testing.T) {
	ip := srtnet.IP{}
	ip.Parse("127.0.0.1")

	cif := &CIFHandshake{
		IsRequest:                   false,
		Version:                     4,
		EncryptionField:             0,
		ExtensionField:              2,
		InitialPacketSequenceNumber: circular.New(42, MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500,
		MaxFlowWindowSize:           100,
		HandshakeType:               HSTYPE_CONCLUSION,
		SRTSocketId:                 0x274921,
		SynCookie:                   0x123456,
		PeerIP:                      ip,
		HasHS:                       false,
		HasKM:                       false,
		HasSID:                      false,
		HasCongestionCtl:            false,
	}

	var buf bytes.Buffer

	cif.Marshal(&buf)

	data := hex.EncodeToString(buf.Bytes())

	require.Equal(t, "00000004000000020000002a000005dc00000064ffffffff00274921001234560100007f000000000000000000000000", data)

	cif2 := &CIFHandshake{}

	err := cif2.Unmarshal(buf.Bytes())

	require.NoError(t, err)
	require.Equal(t, cif, cif2)
}

func TestHandshakeV5(t *testing.T) {
	ip := srtnet.IP{}
	ip.Parse("127.0.0.1")

	cif := &CIFHandshake{
		IsRequest:                   false,
		Version:                     5,
		EncryptionField:             0,
		ExtensionField:              0,
		InitialPacketSequenceNumber: circular.New(42, MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500,
		MaxFlowWindowSize:           100,
		HandshakeType:               HSTYPE_CONCLUSION,
		SRTSocketId:                 0x274921,
		SynCookie:                   0x123456,
		PeerIP:                      ip,
		HasHS:                       true,
		HasKM:                       true,
		HasSID:                      true,
		HasCongestionCtl:            true,
		SRTHS: &CIFHandshakeExtension{
			SRTVersion: 0x010402,
			SRTFlags: CIFHandshakeExtensionFlags{
				TSBPDSND:      true,
				TSBPDRCV:      true,
				CRYPT:         true,
				TLPKTDROP:     true,
				PERIODICNAK:   true,
				REXMITFLG:     true,
				STREAM:        false,
				PACKET_FILTER: false,
			},
			RecvTSBPDDelay: 100,
			SendTSBPDDelay: 100,
		},
		SRTKM: &CIFKeyMaterialExtension{
			S:                     0,
			Version:               1,
			PacketType:            2,
			Sign:                  0x2029,
			Resv1:                 0,
			KeyBasedEncryption:    EvenKeyEncrypted,
			KeyEncryptionKeyIndex: 0,
			Cipher:                2,
			Authentication:        0,
			StreamEncapsulation:   2,
			Resv2:                 0,
			Resv3:                 0,
			SLen:                  16,
			KLen:                  16,
			Salt:                  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
			Wrap:                  []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
		},
		StreamId:      "/live/stream.foobar",
		CongestionCtl: "foob",
	}

	var buf bytes.Buffer

	cif.Marshal(&buf)

	data := hex.EncodeToString(buf.Bytes())

	require.Equal(t, "00000005000200070000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000020003000104020000003f006400640004000e122029010000000002000200000004040102030405060708090a0b0c0d0e0f10f0f1f2f3f4f5f6f71112131415161718191a1b1c1d1e1f200005000576696c2f74732f656d6165726f6f662e0072616200060001626f6f66", data)

	cif2 := &CIFHandshake{}

	err := cif2.Unmarshal(buf.Bytes())

	require.NoError(t, err)
	require.Equal(t, cif, cif2)
}

func TestInvalidHandshake(t *testing.T) {
	data, err := hex.DecodeString("00000005000200070000002a000005dc00000064ffffffff")
	require.NoError(t, err)

	cif := &CIFHandshake{}

	err = cif.Unmarshal(data)
	require.Error(t, err)

	data, err = hex.DecodeString("00000005000200070000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000")
	require.NoError(t, err)

	cif = &CIFHandshake{}

	err = cif.Unmarshal(data)
	require.Error(t, err)
}

func FuzzHandshake(f *testing.F) {
	f.Add("00000005000200070000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000020003000104020000003f006400640004000e122029010000000002000200000004040102030405060708090a0b0c0d0e0f10f0f1f2f3f4f5f6f71112131415161718191a1b1c1d1e1f200005000576696c2f74732f656d6165726f6f662e0072616200060001626f6f66")
	f.Add("00000005000200070000002a000005dc00000064ffffffff00274921001234560100007f000000000000000000000000")
	f.Add("00000005000200070000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000")

	f.Fuzz(func(t *testing.T, orig string) {
		data, err := hex.DecodeString(orig)
		if err != nil {
			return
		}

		if len(data) == 0 {
			return
		}

		cif := &CIFHandshake{}

		err = cif.Unmarshal(data)
		if err != nil {
			return
		}
	})
}

func TestHandshakeV5UnsupportedExtension(t *testing.T) {
	ip := srtnet.IP{}
	ip.Parse("127.0.0.1")

	cif := &CIFHandshake{
		IsRequest:                   false,
		Version:                     5,
		EncryptionField:             0,
		ExtensionField:              0,
		InitialPacketSequenceNumber: circular.New(42, MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500,
		MaxFlowWindowSize:           100,
		HandshakeType:               HSTYPE_CONCLUSION,
		SRTSocketId:                 0x274921,
		SynCookie:                   0x123456,
		PeerIP:                      ip,
		HasHS:                       true,
		HasKM:                       false,
		HasSID:                      true,
		HasCongestionCtl:            true,
		SRTHS: &CIFHandshakeExtension{
			SRTVersion: 0x010402,
			SRTFlags: CIFHandshakeExtensionFlags{
				TSBPDSND:      true,
				TSBPDRCV:      true,
				CRYPT:         true,
				TLPKTDROP:     true,
				PERIODICNAK:   true,
				REXMITFLG:     true,
				STREAM:        false,
				PACKET_FILTER: false,
			},
			RecvTSBPDDelay: 100,
			SendTSBPDDelay: 100,
		},
		StreamId:      "/live/stream.foobar",
		CongestionCtl: "foob",
	}

	var buf bytes.Buffer

	cif.Marshal(&buf)

	data := hex.EncodeToString(buf.Bytes())

	require.Equal(t, "00000005000000050000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000020003000104020000003f006400640005000576696c2f74732f656d6165726f6f662e0072616200060001626f6f66", data)

	// Adding an unknown extension bd01000400000000000000000000000000000000 (extensionType = 48385, extensionLen = 4)
	decoded, err := hex.DecodeString("00000005000000050000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000020003000104020000003f00640064bd010004000000000000000000000000000000000005000576696c2f74732f656d6165726f6f662e0072616200060001626f6f66")
	require.NoError(t, err)

	buf.Reset()
	buf.Write(decoded)

	cif2 := &CIFHandshake{}

	err = cif2.Unmarshal(buf.Bytes())

	require.NoError(t, err)
	require.Equal(t, cif, cif2)
}

func TestHandshakeV5LongerExtensionMessage(t *testing.T) {
	// The handshake extension message has 8 more bytes (1122334455667788), as from libsrt 1.6. The stream ID follows.
	data, err := hex.DecodeString("00000005000000050000002a000005dc00000064ffffffff00274921001234560100007f00000000000000000000000000020005000106000000003f0064006411223344556677880005000576696c2f74732f656d6165726f6f662e00726162")
	require.NoError(t, err)

	cif := &CIFHandshake{}

	require.NoError(t, cif.Unmarshal(data))
	require.Equal(t, uint32(0x010600), cif.SRTHS.SRTVersion)
	require.Equal(t, uint16(100), cif.SRTHS.SendTSBPDDelay)
	require.Equal(t, "/live/stream.foobar", cif.StreamId)
}

func TestHandshakeV5Group(t *testing.T) {
	cif := &CIFHandshake{
		Version:                     5,
		InitialPacketSequenceNumber: circular.New(42, MAX_SEQUENCENUMBER),
		HandshakeType:               HSTYPE_CONCLUSION,
		HasGroup:                    true,
		GroupID:                     0x40000001,
		GroupData:                   0x01000000,
	}

	var buf bytes.Buffer

	cif.Marshal(&buf)

	// As libsrt sends it: type 8, a length of 2 words, the ID with bit 30 set, and the type broadcast without weight
	require.Equal(t, "000800024000000101000000", hex.EncodeToString(buf.Bytes()[48:]))

	cif2 := &CIFHandshake{}

	require.NoError(t, cif2.Unmarshal(buf.Bytes()))
	require.Equal(t, cif, cif2) // Including the extension field, whose config flag Marshal has set
	require.Equal(t, uint16(4), cif2.ExtensionField)

	// Too short, by its length field and by its data
	require.Error(t, cif2.Unmarshal(append(buf.Bytes()[:48:48], 0, 8, 0, 1, 0x40, 0, 0, 1, 1, 0, 0, 0)))
	require.Error(t, cif2.Unmarshal(buf.Bytes()[:56]))

	// Version 4 has no groups
	buf.Bytes()[3] = 4

	require.NoError(t, cif2.Unmarshal(buf.Bytes()))
	require.False(t, cif2.HasGroup)
}

func TestHandshakeString(t *testing.T) {
	ip := srtnet.IP{}
	ip.Parse("127.0.0.1")

	cif := &CIFHandshake{
		IsRequest:                   false,
		Version:                     5,
		EncryptionField:             0,
		ExtensionField:              0,
		InitialPacketSequenceNumber: circular.New(42, MAX_SEQUENCENUMBER),
		MaxTransmissionUnitSize:     1500,
		MaxFlowWindowSize:           100,
		HandshakeType:               HSTYPE_CONCLUSION,
		SRTSocketId:                 0x274921,
		SynCookie:                   0x123456,
		PeerIP:                      ip,
		HasHS:                       true,
		HasKM:                       false,
		HasSID:                      true,
		HasCongestionCtl:            false,
		SRTHS: &CIFHandshakeExtension{
			SRTVersion: 0x010402,
			SRTFlags: CIFHandshakeExtensionFlags{
				TSBPDSND:      true,
				TSBPDRCV:      true,
				CRYPT:         true,
				TLPKTDROP:     true,
				PERIODICNAK:   true,
				REXMITFLG:     true,
				STREAM:        false,
				PACKET_FILTER: false,
			},
			RecvTSBPDDelay: 100,
			SendTSBPDDelay: 100,
		},
		SRTKM:    nil,
		StreamId: "/live/stream.foobar",
	}

	require.Greater(t, len(cif.String()), 0)
}

func TestKM(t *testing.T) {
	cif := &CIFKeyMaterialExtension{
		S:                     0,
		Version:               1,
		PacketType:            2,
		Sign:                  0x2029,
		Resv1:                 0,
		KeyBasedEncryption:    EvenKeyEncrypted,
		KeyEncryptionKeyIndex: 0,
		Cipher:                2,
		Authentication:        0,
		StreamEncapsulation:   2,
		Resv2:                 0,
		Resv3:                 0,
		SLen:                  16,
		KLen:                  16,
		Salt:                  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
		Wrap:                  []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
	}

	var buf bytes.Buffer

	cif.Marshal(&buf)

	data := hex.EncodeToString(buf.Bytes())

	require.Equal(t, "122029010000000002000200000004040102030405060708090a0b0c0d0e0f10f0f1f2f3f4f5f6f71112131415161718191a1b1c1d1e1f20", data)

	cif2 := &CIFKeyMaterialExtension{}

	err := cif2.Unmarshal(buf.Bytes())

	require.NoError(t, err)
	require.Equal(t, cif, cif2)
}

func TestKMString(t *testing.T) {
	cif := &CIFKeyMaterialExtension{
		S:                     0,
		Version:               1,
		PacketType:            2,
		Sign:                  0x2029,
		Resv1:                 0,
		KeyBasedEncryption:    EvenKeyEncrypted,
		KeyEncryptionKeyIndex: 0,
		Cipher:                2,
		Authentication:        0,
		StreamEncapsulation:   2,
		Resv2:                 0,
		Resv3:                 0,
		SLen:                  16,
		KLen:                  16,
		Salt:                  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
		Wrap:                  []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20},
	}

	require.Greater(t, len(cif.String()), 0)
}

func TestHandshakeKMErrorResponse(t *testing.T) {
	// A KM error response has no key. It must be parsed, such that the caller learns why the key exchange failed.
	for _, kmError := range []uint32{KM_NOSECRET, KM_BADSECRET, KM_BADCRYPTOMODE} {
		cif := &CIFHandshake{
			Version:                     5,
			InitialPacketSequenceNumber: circular.New(0, MAX_SEQUENCENUMBER),
			MaxTransmissionUnitSize:     1500,
			MaxFlowWindowSize:           8192,
			HandshakeType:               HSTYPE_CONCLUSION,
			HasHS:                       true,
			SRTHS:                       &CIFHandshakeExtension{SRTVersion: 0x010401},
			HasKM:                       true,
			SRTKM:                       &CIFKeyMaterialExtension{Error: kmError},
		}

		var data bytes.Buffer
		require.NoError(t, cif.Marshal(&data))

		parsed := &CIFHandshake{}
		require.NoError(t, parsed.Unmarshal(data.Bytes()))
		require.True(t, parsed.HasKM)
		require.Equal(t, kmError, parsed.SRTKM.Error)
	}
}
