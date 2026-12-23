package srt

import (
	"bytes"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestEncryptionInteropLibsrtListener checks the dialer against srt-live-transmit as a listener with different
// passphrase settings. A libsrt listener without enforced encryption answers a key it can't use with a KM error
// response. The dial must fail right away with a clear error, instead of timing out. It's skipped if
// srt-live-transmit is not installed.
func TestEncryptionInteropLibsrtListener(t *testing.T) {
	slt := requireSrtLiveTransmit(t)

	tests := []struct {
		name  string
		port  int
		query string
		err   string
	}{
		{"same passphrase", 6341, "passphrase=foobarfoobar", ""},
		{"different passphrase", 6342, "passphrase=barfoobarfoo&enforcedencryption=0", "the peer has a different passphrase"},
		{"no passphrase", 6343, "enforcedencryption=0", "the peer has no passphrase"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			url := fmt.Sprintf("srt://127.0.0.1:%d?mode=listener&%s", tc.port, tc.query)
			cmd := exec.Command(slt, "-q", url, "file://con")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			require.NoError(t, cmd.Start())
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
				t.Logf("srt-live-transmit: %s", stderr.String())
			}()

			config := DefaultConfig()
			config.Passphrase = "foobarfoobar"
			config.ConnectionTimeout = 300 * time.Millisecond

			// Wait until srt-live-transmit listens
			var conn Conn
			var err error
			var took time.Duration
			for range 20 {
				start := time.Now()
				conn, err = Dial("srt", fmt.Sprintf("127.0.0.1:%d", tc.port), config)
				took = time.Since(start)
				if err == nil || !bytes.Contains([]byte(err.Error()), []byte("connection timeout")) {
					break
				}
			}

			if tc.err == "" {
				require.NoError(t, err)
				conn.Close()
				return
			}

			require.ErrorIs(t, err, ErrKeyMaterial)
			require.ErrorContains(t, err, tc.err)
			require.Less(t, took, time.Second, "the dial didn't fail right away")
		})
	}
}
