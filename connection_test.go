package srt

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryption(t *testing.T) {
	message := "Hello World!"
	passphrase := "foobarfoobar"
	channel := NewPubSub(PubSubConfig{})

	config := DefaultConfig()
	config.EnforcedEncryption = true

	server := Server{
		Addr:   "127.0.0.1:6003",
		Config: &config,
		HandleConnect: func(req ConnRequest) ConnType {
			if req.IsEncrypted() {
				if err := req.SetPassphrase(passphrase); err != nil {
					return REJECT
				}
			}

			streamid := req.StreamId()

			switch streamid {
			case "publish":
				return PUBLISH
			case "subscribe":
				return SUBSCRIBE
			}

			return REJECT
		},
		HandlePublish: func(conn Conn) {
			channel.Publish(conn)

			conn.Close()
		},
		HandleSubscribe: func(conn Conn) {
			channel.Subscribe(conn)

			conn.Close()
		},
	}

	err := server.Listen()
	require.NoError(t, err)

	defer server.Shutdown()

	go func() {
		err := server.Serve()
		if err == ErrServerClosed {
			return
		}
		require.NoError(t, err)
	}()

	{
		// Reject connection if wrong password is set
		config := DefaultConfig()
		config.StreamId = "subscribe"
		config.Passphrase = "barfoobarfoo"

		_, err := Dial("srt", "127.0.0.1:6003", config)
		require.Error(t, err)
	}
	// Test transmitting an encrypted message

	readerConnected := make(chan struct{})
	readerDone := make(chan struct{})

	dataReader1 := newRecvBuffer(len(message))

	go func() {
		defer close(readerDone)

		config := DefaultConfig()
		config.StreamId = "subscribe"
		config.Passphrase = "foobarfoobar"

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		close(readerConnected)

		buffer := make([]byte, 2048)

		for {
			n, err := conn.Read(buffer)
			if n != 0 {
				dataReader1.Write(buffer[:n])
			}

			if err != nil {
				break
			}
		}

		err = conn.Close()
		require.NoError(t, err)
	}()

	<-readerConnected

	writerDone := make(chan struct{})

	go func() {
		defer close(writerDone)

		config := DefaultConfig()
		config.StreamId = "publish"
		config.Passphrase = "foobarfoobar"

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		n, err := conn.Write([]byte(message))
		if !assert.NoError(t, err) {
			panic(err.Error())
		}
		assert.Equal(t, 12, n)

		// Close as soon as the reader has all the data, the connection's buffers are flushed on close
		waitOrFail(t, dataReader1.Done(), 5*time.Second, "the reader didn't receive all the data")

		err = conn.Close()
		assert.NoError(t, err)
	}()

	<-writerDone
	<-readerDone

	reader1 := dataReader1.String()

	require.Equal(t, message, reader1)
}

// Test for https://github.com/datarhei/gosrt/pull/94
func TestEncryptionRetransmit(t *testing.T) {
	message := "Hello World!"
	passphrase := "foobarfoobar"
	channel := NewPubSub(PubSubConfig{})

	config := DefaultConfig()
	config.EnforcedEncryption = true

	server := Server{
		Addr:   "127.0.0.1:6003",
		Config: &config,
		HandleConnect: func(req ConnRequest) ConnType {
			if req.IsEncrypted() {
				if err := req.SetPassphrase(passphrase); err != nil {
					return REJECT
				}
			}

			streamid := req.StreamId()

			switch streamid {
			case "publish":
				return PUBLISH
			case "subscribe":
				return SUBSCRIBE
			}

			return REJECT
		},
		HandlePublish: func(conn Conn) {
			channel.Publish(conn)

			conn.Close()
		},
		HandleSubscribe: func(conn Conn) {
			channel.Subscribe(conn)

			conn.Close()
		},
	}

	err := server.Listen()
	require.NoError(t, err)

	defer server.Shutdown()

	go func() {
		err := server.Serve()
		if err == ErrServerClosed {
			return
		}
		require.NoError(t, err)
	}()

	{
		// Reject connection if wrong password is set
		config := DefaultConfig()
		config.StreamId = "subscribe"
		config.Passphrase = "barfoobarfoo"

		_, err := Dial("srt", "127.0.0.1:6003", config)
		require.Error(t, err)
	}

	// Test transmitting an encrypted message

	readerConnected := make(chan struct{})
	readerDone := make(chan struct{})

	dataReader1 := newRecvBuffer(5 * len(message))

	go func() {
		defer close(readerDone)

		config := DefaultConfig()
		config.StreamId = "subscribe"
		config.Passphrase = "foobarfoobar"

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		close(readerConnected)

		buffer := make([]byte, 2048)

		for {
			n, err := conn.Read(buffer)
			if n != 0 {
				dataReader1.Write(buffer[:n])
			}

			if err != nil {
				break
			}
		}

		err = conn.Close()
		require.NoError(t, err)
	}()

	<-readerConnected

	// The writer publishes through a proxy that drops every 2nd original data packet, such that they have to be
	// retransmitted. It's stopped at the end of the test, such that the writer's SHUTDOWN still passes it.
	proxy := &LossyProxy{
		dropRate:             2,
		dropOriginalDataOnly: true,
	}
	require.NoError(t, proxy.Start("127.0.0.1:6020", "127.0.0.1:6003"))
	defer proxy.Stop()

	writerDone := make(chan struct{})

	go func() {
		defer close(writerDone)

		config := DefaultConfig()
		config.StreamId = "publish"
		config.Passphrase = "foobarfoobar"

		conn, err := Dial("srt", "127.0.0.1:6020", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		for range 5 {
			n, err := conn.Write([]byte(message))
			if !assert.NoError(t, err) {
				panic(err.Error())
			}
			assert.Equal(t, 12, n)
		}

		// Close as soon as the reader has all the data, the connection's buffers are flushed on close
		waitOrFail(t, dataReader1.Done(), 5*time.Second, "the reader didn't receive all the data")

		stats := Statistics{}
		conn.Stats(&stats)
		assert.Greater(t, stats.Accumulated.PktRetrans, uint64(0), "no packet has been retransmitted")

		err = conn.Close()
		assert.NoError(t, err)
	}()

	<-writerDone
	<-readerDone

	reader1 := dataReader1.String()

	require.Equal(t, message+message+message+message+message, reader1)
}

func TestEncryptionKeySwap(t *testing.T) {
	message := "Hello World!"
	passphrase := "foobarfoobar"
	channel := NewPubSub(PubSubConfig{})

	config := DefaultConfig()
	config.EnforcedEncryption = true

	server := Server{
		Addr:   "127.0.0.1:6003",
		Config: &config,
		HandleConnect: func(req ConnRequest) ConnType {
			if req.IsEncrypted() {
				if err := req.SetPassphrase(passphrase); err != nil {
					return REJECT
				}
			}

			streamid := req.StreamId()

			switch streamid {
			case "publish":
				return PUBLISH
			case "subscribe":
				return SUBSCRIBE
			}

			return REJECT
		},
		HandlePublish: func(conn Conn) {
			channel.Publish(conn)

			conn.Close()
		},
		HandleSubscribe: func(conn Conn) {
			channel.Subscribe(conn)

			conn.Close()
		},
	}

	err := server.Listen()
	require.NoError(t, err)

	defer server.Shutdown()

	go func() {
		err := server.Serve()
		if err == ErrServerClosed {
			return
		}
		require.NoError(t, err)
	}()

	// Test transmitting encrypted messages with key swap in between

	dataReader1 := newRecvBuffer(150 * len(message))

	readerConnected := make(chan struct{})
	readerDone := make(chan struct{})

	go func() {
		defer close(readerDone)

		config := DefaultConfig()
		config.StreamId = "subscribe"
		config.Passphrase = "foobarfoobar"

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		buffer := make([]byte, 2048)

		close(readerConnected)

		for {
			n, err := conn.Read(buffer)
			if n != 0 {
				dataReader1.Write(buffer[:n])
			}

			if err != nil {
				break
			}
		}

		err = conn.Close()
		assert.NoError(t, err)
	}()

	<-readerConnected

	writerDone := make(chan struct{})

	go func() {
		defer close(writerDone)

		config := DefaultConfig()
		config.StreamId = "publish"
		config.Passphrase = "foobarfoobar"
		// Swap encryption key after 50 sent messages
		config.KMPreAnnounce = 10
		config.KMRefreshRate = 30

		conn, err := Dial("srt", "127.0.0.1:6003", config)
		if !assert.NoError(t, err) {
			panic(err.Error())
		}

		// Send 150 messages
		for range 150 {
			n, err := conn.Write([]byte(message))
			if !assert.NoError(t, err) {
				panic(err.Error())
			}
			assert.Equal(t, 12, n)
		}

		// Close as soon as the reader has all the data, the connection's buffers are flushed on close
		waitOrFail(t, dataReader1.Done(), 5*time.Second, "the reader didn't receive all the data")

		err = conn.Close()
		assert.NoError(t, err)
	}()

	<-writerDone
	<-readerDone

	reader1 := dataReader1.String()

	require.Equal(t, strings.Repeat(message, 150), reader1)
}

// TestLowRateACKOverhead measures the control traffic a slow live stream pays
// for. A 1 fps camera at 25 kbit/s puts ~2.4 packets per second on the wire;
// the periodic ACK runs on a 10 ms timer, so without suppression the sender
// receives ~100 ACKs per second regardless — and owes an ACKACK for each.
func TestLowRateACKOverhead(t *testing.T) {
	const (
		addr     = "127.0.0.1:6111"
		interval = 400 * time.Millisecond // 2.5 packets/s, as at 1 fps / 25 kbit/s
		packets  = 10                     // 4 s of stream
	)

	server := Server{
		Addr: addr,
		HandleConnect: func(req ConnRequest) ConnType {
			if req.StreamId() == "publish" {
				return PUBLISH
			}
			return REJECT
		},
		HandlePublish: func(conn Conn) {
			buf := make([]byte, 1316)
			for {
				if _, err := conn.Read(buf); err != nil {
					break
				}
			}
			conn.Close()
		},
	}

	require.NoError(t, server.Listen())
	defer server.Shutdown()

	go func() {
		if err := server.Serve(); err != ErrServerClosed {
			require.NoError(t, err)
		}
	}()

	config := DefaultConfig()
	config.StreamId = "publish"

	conn, err := Dial("srt", addr, config)
	require.NoError(t, err)

	payload := make([]byte, 1316)
	start := time.Now()
	for range packets {
		_, err := conn.Write(payload)
		require.True(t, err == nil || err == io.EOF)
		time.Sleep(interval)
	}
	elapsed := time.Since(start).Seconds()

	stats := &Statistics{}
	conn.Stats(stats)
	conn.Close()

	data := stats.Accumulated.PktSent
	acks := stats.Accumulated.PktRecvACK
	// 72 B per full ACK inbound, and the peer answers each with a 44 B ACKACK
	// outbound; IPv4 + UDP counted in both.
	fmt.Printf("\n%d data pkt (%.1f/s) | %d ack in (%.1f/s) "+
		"| control %.1f kbit/s down, %.1f kbit/s up\n",
		data, float64(data)/elapsed,
		acks, float64(acks)/elapsed,
		float64(acks)*72*8/1000/elapsed, float64(acks)*44*8/1000/elapsed)

	// One ACK per data packet plus a handshake handful is healthy; the 10 ms
	// timer unsuppressed would put this in the hundreds.
	require.Less(t, acks, uint64(4*packets),
		"periodic ACKs are not being suppressed on an idle link")
}
