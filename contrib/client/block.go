package main

import (
	"errors"
	"io"
	"net/url"

	srt "github.com/datarhei/gosrt"
)

// mpegtsPacketSize is the size of an MPEG-TS packet. SRT carries MPEG-TS in blocks of a multiple of it, usually
// 7 packets (1316 bytes) per SRT packet. Some receivers, e.g. SRS, reject SRT packets of another length.
const mpegtsPacketSize = 188

// defaultBlockSize is the usual size of a block of MPEG-TS packets over UDP and SRT.
const defaultBlockSize = 7 * mpegtsPacketSize

// blockReader reads from a stream (e.g. stdin) in whole blocks: every Read returns exactly size bytes, only the
// last one before the end of the stream may be shorter. A stream returns arbitrary lengths, and passing them on
// would split the MPEG-TS packets across SRT packets.
type blockReader struct {
	r    io.ReadCloser
	size int
}

func newBlockReader(r io.ReadCloser, size int) io.ReadCloser {
	return &blockReader{r: r, size: size}
}

func (b *blockReader) Read(p []byte) (int, error) {
	n, err := io.ReadFull(b.r, p[:min(len(p), b.size)])
	if errors.Is(err, io.ErrUnexpectedEOF) {
		// The last, shorter block. The next Read returns io.EOF.
		return n, nil
	}

	return n, err
}

func (b *blockReader) Close() error {
	return b.r.Close()
}

// blockSize returns the size of the blocks to read from a stream for the target address. For an SRT target, it's
// the payload size of an SRT packet, as gosrt caps it with the MSS, rounded down to a multiple of 188 bytes, such
// that each block is sent in exactly one SRT packet, as with libsrt. Otherwise, it's 1316 bytes.
func blockSize(to string) int {
	u, err := url.Parse(to)
	if err != nil || u.Scheme != "srt" {
		return defaultBlockSize
	}

	config := srt.DefaultConfig()
	if err := config.UnmarshalQuery(u.RawQuery); err != nil {
		return defaultBlockSize
	}

	payloadSize := int(config.PayloadSize)
	if config.MSS > srt.SRT_HEADER_SIZE+srt.UDP_HEADER_SIZE {
		payloadSize = min(payloadSize, int(config.MSS)-srt.SRT_HEADER_SIZE-srt.UDP_HEADER_SIZE)
	}

	return max(mpegtsPacketSize, payloadSize/mpegtsPacketSize*mpegtsPacketSize)
}
