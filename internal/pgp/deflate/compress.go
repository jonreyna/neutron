package deflate

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Compress compresses data with alg at the default level.
func Compress(alg packet.CompressionAlgorithm, data []byte) ([]byte, error) {

	var buf bytes.Buffer

	w, err := newWriter(alg, &buf)
	if err != nil {
		return nil, err
	}

	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("compress with %s: %w", alg, err)
	}

	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("compress with %s: %w", alg, err)
	}

	return buf.Bytes(), nil
}

// newWriter returns a writer that compresses with alg into w.
func newWriter(alg packet.CompressionAlgorithm, w io.Writer) (io.WriteCloser, error) {

	switch alg {
	case packet.CompressionUncompressed:
		return nopWriteCloser{w}, nil
	case packet.CompressionZIP:
		fw, err := flate.NewWriter(w, flate.DefaultCompression)
		if err != nil {
			return nil, fmt.Errorf("ZIP writer: %w", err)
		}

		return fw, nil
	case packet.CompressionZLIB:
		return zlib.NewWriter(w), nil
	case packet.CompressionBZip2:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	default:
		return nil, fmt.Errorf("%w: compression %s", packet.ErrUnsupported, alg)
	}
}
