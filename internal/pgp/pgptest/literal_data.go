package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// maxLiteral caps the decompressed size of a vector's expected packets.
const maxLiteral = 1 << 20

// literalData returns the data of the Literal Data packet among the
// decrypted packets a vector gives, decompressing them first if they are
// one Compressed Data packet.
func literalData(tb testing.TB, plaintext []byte) []byte {

	tb.Helper()

	packets, err := packet.Parse(plaintext)
	if err != nil {
		tb.Fatalf("parse expected plaintext: %v", err)
	}

	if c, ok := packets[0].(*packet.Compressed); ok && len(packets) == 1 {
		data, err := deflate.Decompress(c.Algorithm, c.Data, maxLiteral)
		if err != nil {
			tb.Fatalf("decompress expected plaintext: %v", err)
		}

		if packets, err = packet.Parse(data); err != nil {
			tb.Fatalf("parse decompressed plaintext: %v", err)
		}
	}

	for _, p := range packets {
		if lit, ok := p.(*packet.Literal); ok {
			return lit.Data
		}
	}

	tb.Fatal("expected plaintext has no Literal Data packet")

	return nil
}
