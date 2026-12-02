package deflate

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrTooLarge reports data that decompresses to more than the limit.
var ErrTooLarge = errors.New("too large")

// Decompress decompresses data compressed with alg. It returns
// [ErrTooLarge] if the result would be longer than limit octets, and an
// error wrapping [packet.ErrMalformed] for corrupt data.
func Decompress(alg packet.CompressionAlgorithm, data []byte, limit int) ([]byte, error) {

	r, err := newReader(alg, data)
	if err != nil {
		return nil, err
	}

	defer r.Close() //nolint:errcheck // a reader's Close reports nothing ReadAll didn't

	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: decompress %s: %w", packet.ErrMalformed, alg, err)
	}

	if len(out) > limit {
		return nil, fmt.Errorf("%w: more than %d octets", ErrTooLarge, limit)
	}

	return out, nil
}

// newReader returns a reader that decompresses data with alg.
func newReader(alg packet.CompressionAlgorithm, data []byte) (io.ReadCloser, error) {

	switch alg {
	case packet.CompressionUncompressed:
		return io.NopCloser(bytes.NewReader(data)), nil
	case packet.CompressionZIP:
		return flate.NewReader(bytes.NewReader(data)), nil
	case packet.CompressionZLIB:
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%w: ZLIB header: %w", packet.ErrMalformed, err)
		}

		return zr, nil
	case packet.CompressionBZip2:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	default:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	}
}
