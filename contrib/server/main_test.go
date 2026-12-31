package main

import (
	"errors"
	"net"
	"testing"

	srt "github.com/datarhei/gosrt"
	"github.com/stretchr/testify/require"
)

// connRequest is a connection request as handleConnect sees it. Methods that handleConnect doesn't call panic.
type connRequest struct {
	srt.ConnRequest

	streamId   string
	encrypted  bool
	passphrase string

	rejected srt.RejectionReason
}

func (r *connRequest) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6000}
}

func (r *connRequest) Version() uint32 { return 5 }

func (r *connRequest) StreamId() string { return r.streamId }

func (r *connRequest) IsEncrypted() bool { return r.encrypted }

func (r *connRequest) SetPassphrase(p string) error {
	if !r.encrypted {
		return errors.New("not encrypted")
	}

	if p != r.passphrase {
		return errors.New("wrong passphrase")
	}

	return nil
}

func (r *connRequest) Reject(reason srt.RejectionReason) {
	if r.rejected == 0 {
		r.rejected = reason
	}
}

func TestHandleConnectPassphrase(t *testing.T) {
	tests := []struct {
		name       string
		passphrase string // the server's
		encrypted  bool
		callerPass string
		mode       srt.ConnType
		rejected   srt.RejectionReason
	}{
		{"no passphrase, not encrypted", "", false, "", srt.PUBLISH, 0},
		// Rejected by Accept, with EnforcedEncryption
		{"no passphrase, encrypted", "", true, "foobarfoobar", srt.PUBLISH, 0},
		{"passphrase, not encrypted", "foobarfoobar", false, "", srt.REJECT, srt.REJ_UNSECURE},
		{"passphrase, encrypted", "foobarfoobar", true, "foobarfoobar", srt.PUBLISH, 0},
		{"passphrase, encrypted with another one", "foobarfoobar", true, "barfoobarfoo", srt.REJECT, srt.REJ_BADSECRET},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &server{
				app:        "/",
				passphrase: tc.passphrase,
				channels:   map[string]srt.PubSub{},
			}

			req := &connRequest{
				streamId:   "publish:/live/stream",
				encrypted:  tc.encrypted,
				passphrase: tc.callerPass,
			}

			require.Equal(t, tc.mode, s.handleConnect(req))
			require.Equal(t, tc.rejected, req.rejected)
		})
	}
}
