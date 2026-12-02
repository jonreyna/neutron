package deflate

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"sync"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Idle compression streams for reuse, one pool per algorithm. A DEFLATE
// compressor allocates about 1 MB of state, far more than the XAttr and
// other small messages it usually compresses.
//
//nolint:gochecknoglobals // process-wide pools are the point: compressors outlive each call
var (
	// zipStreams holds idle ZIP streams.
	zipStreams sync.Pool
	// zlibStreams holds idle ZLIB streams.
	zlibStreams sync.Pool
)

// Compress compresses the concatenation of parts with alg at the default
// level. It reuses a pooled compressor, reset to the state a new one
// starts in, so the output is the same as from a new one.
func Compress(alg packet.CompressionAlgorithm, parts ...[]byte) ([]byte, error) {

	if alg == packet.CompressionUncompressed {
		return bytes.Join(parts, nil), nil
	}

	pool, err := streamPool(alg)
	if err != nil {
		return nil, err
	}

	s, err := getStream(pool, alg)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer

	s.target.dst = &buf
	s.w.Reset(&s.target)

	for _, p := range parts {
		if _, err := s.w.Write(p); err != nil {
			return nil, fmt.Errorf("compress with %s: %w", alg, err)
		}
	}

	if err := s.w.Close(); err != nil {
		return nil, fmt.Errorf("compress with %s: %w", alg, err)
	}

	s.target.dst = nil
	pool.Put(s)

	return buf.Bytes(), nil
}

// streamPool returns the pool of idle streams for alg.
func streamPool(alg packet.CompressionAlgorithm) (*sync.Pool, error) {

	switch alg {
	case packet.CompressionZIP:
		return &zipStreams, nil
	case packet.CompressionZLIB:
		return &zlibStreams, nil
	case packet.CompressionUncompressed, packet.CompressionBZip2:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	default:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	}
}

// getStream returns an idle stream from pool, or a new one for alg.
func getStream(pool *sync.Pool, alg packet.CompressionAlgorithm) (*stream, error) {

	if s, ok := pool.Get().(*stream); ok {
		return s, nil
	}

	s := &stream{}

	if alg == packet.CompressionZLIB {
		s.w = zlib.NewWriter(&s.target)

		return s, nil
	}

	fw, err := flate.NewWriter(&s.target, flate.DefaultCompression)
	if err != nil {
		return nil, fmt.Errorf("ZIP writer: %w", err)
	}

	s.w = fw

	return s, nil
}
