package srt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()
	err := config.Validate()
	if err != nil {
		require.NoError(t, err, "Failed to verify the default configuration: %s", err)
	}
}

func TestValidateFC(t *testing.T) {
	// As in libsrt, the flow window must be at least 32 packets
	config := DefaultConfig()
	config.FC = MIN_FC_PACKETS - 1
	require.Error(t, config.Validate())

	config = DefaultConfig()
	config.FC = MIN_FC_PACKETS
	require.NoError(t, config.Validate())
}

func TestMarshalUnmarshal(t *testing.T) {
	wantConfig := Config{
		Congestion:            "xxx",
		ConnectionTimeout:     42 * time.Second,
		DriftTracer:           false,
		EnforcedEncryption:    false,
		FC:                    42,
		GroupConnect:          true,
		GroupStabilityTimeout: 42 * time.Second,
		InputBW:               42,
		IPTOS:                 42,
		IPTTL:                 42,
		IPv6Only:              42,
		KMPreAnnounce:         42,
		KMRefreshRate:         42,
		Latency:               42 * time.Second,
		LossMaxTTL:            42,
		MaxBW:                 42,
		MessageAPI:            true,
		MinInputBW:            42,
		MSS:                   42,
		NAKReport:             false,
		OverheadBW:            42,
		PacketFilter:          "FEC",
		Passphrase:            "foobar",
		PayloadSize:           42,
		PBKeylen:              42,
		PeerIdleTimeout:       42 * time.Second,
		PeerLatency:           42 * time.Second,
		ReceiverBufferSize:    42,
		ReceiverLatency:       42 * time.Second,
		SendBufferSize:        42,
		SendDropDelay:         42 * time.Second,
		StreamId:              "foobaz",
		TooLatePacketDrop:     false,
		TransmissionType:      "yyy",
		TSBPDMode:             false,
		UDPReceiveBufferSize:  42,
		UDPSendBufferSize:     42,
		Logger:                nil,
	}

	url := wantConfig.MarshalURL("localhost:6000")

	config := Config{}
	config.UnmarshalURL(url)

	require.Equal(t, wantConfig, config)
}

func TestReceiveBufferPackets(t *testing.T) {
	tests := []struct {
		name    string
		rcvbuf  uint32
		mss     uint32
		fc      uint32
		packets uint32
	}{
		{"unset", 0, 1500, 25600, DEFAULT_RCVBUF_PACKETS},
		{"unset is not capped at FC", 0, 1500, 100, DEFAULT_RCVBUF_PACKETS},
		{"libsrt default in bytes", 8192 * 1472, 1500, 25600, 8192},
		{"rounded down", 8192*1472 + 1471, 1500, 25600, 8192},
		{"smaller MSS", 1000 * 972, 1000, 25600, 1000},
		{"below minimum", 1000, 1500, 25600, MIN_FC_PACKETS},
		{"exactly minimum", MIN_FC_PACKETS * 1472, 1500, 25600, MIN_FC_PACKETS},
		{"capped at FC", 100_000_000, 1500, 25600, 25600},
		{"capped at small FC", 8192 * 1472, 1500, 100, 100},
		{"minimum capped at FC", 1000, 1500, MIN_FC_PACKETS, MIN_FC_PACKETS},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			config.ReceiverBufferSize = tc.rcvbuf
			config.MSS = tc.mss
			config.PayloadSize = min(config.PayloadSize, tc.mss-SRT_HEADER_SIZE-UDP_HEADER_SIZE)
			config.FC = tc.fc
			require.NoError(t, config.Validate())

			require.Equal(t, tc.packets, config.receiveBufferPackets())
		})
	}
}

func TestFlightCapacity(t *testing.T) {
	tests := []struct {
		name    string
		rcvbuf  uint32
		fc      uint32
		packets uint32
	}{
		{"default", 0, 25600, DEFAULT_RCVBUF_PACKETS},
		{"default capped at FC", 0, 1000, 1000},
		{"receive buffer", 100 * 1472, 25600, 100},
		{"receive buffer capped at FC", 8192 * 1472, 1000, 1000},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			config.ReceiverBufferSize = tc.rcvbuf
			config.FC = tc.fc
			require.NoError(t, config.Validate())

			require.Equal(t, tc.packets, config.flightCapacity())
		})
	}
}

func TestValidateLatency(t *testing.T) {
	// The handshake carries the latencies as 16 bits of milliseconds
	for _, tc := range []struct {
		name  string
		set   func(c *Config)
		valid bool
	}{
		{"Latency 65535ms", func(c *Config) { c.Latency = 65535 * time.Millisecond }, true},
		{"Latency 65536ms", func(c *Config) { c.Latency = 65536 * time.Millisecond }, false},
		{"ReceiverLatency 70s", func(c *Config) { c.ReceiverLatency = 70 * time.Second }, false},
		{"PeerLatency 70s", func(c *Config) { c.PeerLatency = 70 * time.Second }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := DefaultConfig()
			tc.set(&config)

			err := config.Validate()
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "must not be larger than 1m5.535s")
			}
		})
	}
}

func TestValidateLossMinTTL(t *testing.T) {
	config := DefaultConfig()
	config.LossMaxTTL = 10
	config.LossMinTTL = 10
	require.NoError(t, config.Validate())

	config.LossMinTTL = 11
	require.ErrorContains(t, config.Validate(), "LossMinTTL")
}

func TestValidateLossMaxDelay(t *testing.T) {
	config := DefaultConfig()
	config.LossMaxTTL = 50
	config.LossMaxDelay = 150 * time.Millisecond
	require.NoError(t, config.Validate())

	config.LossMaxDelay = -time.Millisecond
	require.ErrorContains(t, config.Validate(), "LossMaxDelay")

	config.LossMaxTTL = 0
	config.LossMaxDelay = 150 * time.Millisecond
	require.ErrorContains(t, config.Validate(), "LossMaxDelay")
}

func TestLossMaxDelayNotInURL(t *testing.T) {
	config := DefaultConfig()
	config.LossMaxTTL = 50
	config.LossMaxDelay = 150 * time.Millisecond
	require.NotContains(t, config.MarshalQuery(), "lossmaxdelay")
}

func TestLossMinTTLNotInURL(t *testing.T) {
	config := DefaultConfig()
	config.LossMaxTTL = 10
	config.LossMinTTL = 5
	require.NotContains(t, config.MarshalQuery(), "lossminttl")
}

func TestValidatePartialPacketFilter(t *testing.T) {
	config := DefaultConfig()
	config.PacketFilter = "fec"
	require.NoError(t, config.Validate(), "a receiver may set only the type")

	config.PacketFilter = "fec,rows:0"
	require.ErrorContains(t, config.Validate(), "PacketFilter")
}
