package srt

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/datarhei/gosrt/packet"
	"github.com/stretchr/testify/require"
)

// groupListener listens for groups, and passes on the requests that reach the application.
func groupListener(t *testing.T) (*listener, <-chan ConnRequest) {
	config := DefaultConfig()
	config.GroupConnect = true
	config.EnforcedEncryption = false // The links of a group are checked regardless
	config.Logger = NewLogger([]string{"data:recv:dump"})

	ln, err := Listen("srt", "127.0.0.1:6003", config)
	require.NoError(t, err)
	t.Cleanup(ln.Close)

	requests := make(chan ConnRequest, 16)
	go func() {
		for {
			req, err := ln.Accept2()
			if err != nil {
				return
			}
			requests <- req
		}
	}()

	return ln.(*listener), requests
}

// callerGroup returns the caller's side of a group.
func callerGroup(t *testing.T, streamId string) *group {
	g := &group{
		key:   groupKey{id: 1<<30 | 1, streamId: streamId},
		start: time.Now(),
		next:  groupISN,
	}
	t.Cleanup(g.close)

	return g
}

// dialLink dials a link of a group. The result of the handshake is sent to the returned channel.
func dialLink(g *group, set func(*Config)) <-chan error {
	config := DefaultConfig()
	config.StreamId = g.key.streamId
	config.Passphrase = "foobarfoobar"
	if set != nil {
		set(&config)
	}

	result := make(chan error, 1)
	go func() {
		_, err := dial(context.Background(), "srt", GroupLink{Address: "127.0.0.1:6003"}, config, g)
		result <- err
	}()

	return result
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timeout")
		panic("unreachable")
	}
}

func acceptGroup(t *testing.T, req ConnRequest) Conn {
	t.Helper()

	require.NoError(t, req.SetPassphrase("foobarfoobar"))
	conn, err := req.Accept()
	require.NoError(t, err)

	return conn
}

func rejection(reason RejectionReason) string {
	return "connection rejected: " + packet.HandshakeType(reason).String()
}

// groupConclusion is the conclusion request of a link of a broadcast group.
func groupConclusion() *packet.CIFHandshake {
	return &packet.CIFHandshake{
		Version: 5, IsRequest: true, MaxTransmissionUnitSize: MAX_MSS_SIZE, HasHS: true, SRTHS: mtuTestExtension(),
		HasGroup: true, GroupID: 1<<30 | 1, GroupData: 1 << 24,
	}
}

func TestListenGroupUnanswered(t *testing.T) {
	setup := func(t *testing.T) (req *connRequest, first, second *conclusionCaller) {
		ln, _ := groupListener(t)
		first, second = newConclusionCaller(t, ln, groupConclusion()), newConclusionCaller(t, ln, groupConclusion())

		req = first.send()
		require.NotNil(t, req)
		require.Nil(t, second.send())

		return req, first, second
	}

	t.Run("accept", func(t *testing.T) {
		req, first, second := setup(t)

		req.SetReceiverLatency(500 * time.Millisecond)
		req.SetPeerLatency(600 * time.Millisecond)
		conn, err := req.Accept()
		require.NoError(t, err)
		require.Nil(t, second.send())

		for _, c := range []*conclusionCaller{first, second} {
			response := c.response()
			require.Equal(t, packet.HSTYPE_CONCLUSION, response.HandshakeType)
			require.Equal(t, uint32(1<<30|1), response.GroupID)
			require.Equal(t, uint16(500), response.SRTHS.RecvTSBPDDelay)
			require.Equal(t, uint16(600), response.SRTHS.SendTSBPDDelay)
		}

		require.Len(t, conn.(*srtConn).snd.(*group).snapshot(), 2)
	})

	t.Run("reject", func(t *testing.T) {
		req, first, second := setup(t)

		req.Reject(REJ_PEER)
		require.Equal(t, packet.HandshakeType(REJ_PEER), first.response().HandshakeType)

		// The second link is the first one of a new group
		require.NotNil(t, second.send())
	})
}

func TestListenGroupClosing(t *testing.T) {
	ln, _ := groupListener(t)
	first, second := newConclusionCaller(t, ln, groupConclusion()), newConclusionCaller(t, ln, groupConclusion())

	conn, err := first.send().Accept()
	require.NoError(t, err)

	// The last link is gone, but the listener hasn't removed the group yet
	group := conn.(*srtConn).snd.(*group)
	group.lock.Lock()
	group.links = nil
	group.lock.Unlock()

	require.Nil(t, second.send())

	conn.Close()
	waitForGroups(t, ln, 0)

	_, err = second.send().Accept()
	require.NoError(t, err)
	require.Equal(t, packet.HSTYPE_CONCLUSION, second.response().HandshakeType)
}

// waitForGroups waits until the listener has that many groups.
func waitForGroups(t *testing.T, ln *listener, groups int) {
	t.Helper()

	require.Eventually(t, func() bool {
		ln.lock.RLock()
		defer ln.lock.RUnlock()

		return len(ln.groups) == groups
	}, 5*time.Second, time.Millisecond)
}

func TestListenGroupLinks(t *testing.T) {
	ln, requests := groupListener(t)
	g := callerGroup(t, "foobar")

	link := dialLink(g, nil)
	conn := acceptGroup(t, receive(t, requests)).(*srtConn)
	require.NoError(t, receive(t, link))

	// Only the encrypted packet is logged, as for a single connection
	_, err := g.conn.Write([]byte("plaintext"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	p, err := conn.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, "plaintext", string(p.Data()))
	require.Len(t, ln.config.Logger.Listen(), 1)

	for _, tc := range []struct {
		name   string
		set    func(*Config)
		reason RejectionReason
	}{
		{"no passphrase", func(c *Config) { c.Passphrase = "" }, REJ_BADSECRET},
		{"wrong passphrase", func(c *Config) { c.Passphrase = "barfoobarfoo" }, REJ_BADSECRET},
		{"smaller payload", func(c *Config) { c.MSS, c.PayloadSize = 1000, 900 }, REJ_RESOURCE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.EqualError(t, receive(t, dialLink(g, tc.set)), rejection(tc.reason))
		})
	}

	// The same ID with another stream ID is another group
	link = dialLink(callerGroup(t, "barfoo"), nil)
	acceptGroup(t, receive(t, requests))
	require.NoError(t, receive(t, link))

	for range maxGroupLinks - 1 {
		require.NoError(t, receive(t, dialLink(g, nil)))
	}
	require.EqualError(t, receive(t, dialLink(g, nil)), rejection(REJ_RESOURCE))
	require.Empty(t, requests)

	// The group ends with its last link
	g.close()
	receive(t, conn.ctx.Done())
	waitForGroups(t, ln, 1)
}

func TestDialGroup(t *testing.T) {
	ln, requests := groupListener(t)

	config := DefaultConfig()
	config.StreamId = "foobar"
	config.ConnectionTimeout = 200 * time.Millisecond

	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer dead.Close()

	deadLink := GroupLink{
		Address:   dead.LocalAddr().String(),
		LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 6004},
	}
	_, err = DialGroup(context.Background(), "srt", []GroupLink{deadLink}, config)
	require.ErrorContains(t, err, "timeout")

	require.NoError(t, dead.SetReadDeadline(time.Now().Add(time.Second)))
	_, addr, err := dead.ReadFrom(make([]byte, MAX_MSS_SIZE))
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:6004", addr.String())

	var noContext context.Context
	_, err = DialGroup(noContext, "srt", nil, config)
	require.Error(t, err)

	// The links that haven't been dialed yet don't hold up the return
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err = DialGroup(canceled, "srt", make([]GroupLink, 100), config)
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)

	accepted := make(chan Conn, 1)
	go func() {
		conn, _ := (<-requests).Accept()
		accepted <- conn
	}()

	// A link that can't be connected doesn't hold up the others
	config.ConnectionTimeout = 10 * time.Second
	link := GroupLink{Address: "127.0.0.1:6003"}
	conn, err := DialGroup(context.Background(), "srt", []GroupLink{deadLink, link, link}, config)
	require.NoError(t, err)
	peer := receive(t, accepted)

	g := conn.(*srtConn).snd.(*group)
	waitForLinks := func(lost *groupLink) {
		require.Eventually(t, func() bool {
			links := g.snapshot()
			return len(links) == 2 && !slices.Contains(links, lost)
		}, 5*time.Second, time.Millisecond)
	}

	// A lost link is dialed again
	waitForLinks(nil)
	lost := g.snapshot()[0]
	lost.conn.Close()
	waitForLinks(lost)

	conn.Close()
	waitForGroups(t, ln, 0)
	require.ErrorIs(t, peer.CloseReason(), ErrPeerShutdown)
	require.Empty(t, requests)

	// The dead link isn't being dialed anymore
	require.Eventually(t, func() bool {
		pc, err := net.ListenPacket("udp", "127.0.0.1:6004")
		if err == nil {
			pc.Close()
		}
		return err == nil
	}, 5*time.Second, time.Millisecond)
}
