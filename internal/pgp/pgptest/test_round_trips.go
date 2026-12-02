package pgptest

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// blockSize is the size of a Drive file block.
const blockSize = 4 << 20

// testRoundTrips encrypts data of every size at a block boundary (row 11
// of the failure-mode catalog) with both SEIPD versions, compressed and
// not, and decrypts it again. Compression is left out past one block,
// where it costs time and adds nothing.
func testRoundTrips(t *testing.T, impl Interface) {

	t.Helper()

	key := throwawayKey(t)
	sizes := []int{0, 1, 15, 16, 17, 65535, 65536, blockSize - 1, blockSize, blockSize + 1, 2 * blockSize}

	for _, aead := range []bool{false, true} {
		for _, size := range sizes {
			e := &Encryption{Data: randomBytes(t, size), Recipient: key, AEAD: aead}
			t.Run(fmt.Sprintf("aead=%t/%d octets", aead, size), func(t *testing.T) {

				t.Parallel()
				checkRoundTrip(t, impl, e)
			})

			if size > blockSize {
				continue
			}

			z := *e
			z.Compression = packet.CompressionZLIB
			t.Run(fmt.Sprintf("aead=%t/%d octets/ZLIB", aead, size), func(t *testing.T) {

				t.Parallel()
				checkRoundTrip(t, impl, &z)
			})
		}
	}
}

// checkRoundTrip encrypts as e says and decrypts with e's recipient,
// which must give back the data, with a session key of e's kind.
func checkRoundTrip(t *testing.T, impl Interface, e *Encryption) {

	t.Helper()

	message, err := impl.Encrypt(e)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	got, err := impl.Decrypt(&Decryption{Message: message, Key: e.Recipient})
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	if !bytes.Equal(got.Data, e.Data) {
		t.Fatalf("round trip changed %d octets into %d", len(e.Data), len(got.Data))
	}

	if (got.SessionKey.AEAD != 0) != e.AEAD {
		t.Errorf("session key AEAD = %s, want AEAD %t", got.SessionKey.AEAD, e.AEAD)
	}
}
