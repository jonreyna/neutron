package pgp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
)

// TestUnlockChecksRSASecret checks that an RSA component refuses secret
// fields that don't belong to its public key: another key's, or its own
// with one octet changed. The fields are stored unprotected, so only the
// RSA check can catch them.
func TestUnlockChecksRSASecret(t *testing.T) {

	t.Parallel()

	k := readRSAVectorKey(t)
	primary := k.Primary.decrypted
	subkey := k.Subkeys[0].decrypted

	changed := slices.Clone(primary)
	changed[len(changed)/2] ^= 0x01

	tests := []struct {
		name   string
		fields []byte
		want   error
	}{
		{name: "its own fields", fields: primary},
		{name: "the subkey's fields", fields: subkey, want: ErrMalformed},
		{name: "its own fields with one octet changed", fields: changed, want: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			c := *k.Primary
			c.decrypted = nil
			c.Secret = unprotected(c.Public, tc.fields, checksum(tc.fields))

			_, err := c.unlock(nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("unlock() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// readRSAVectorKey returns the unlocked GnuPG RSA 2048 key from
// gnupg-key-rsa2048-protected, a v4 RSA primary with an RSA subkey.
func readRSAVectorKey(tb testing.TB) *Key {

	tb.Helper()

	data, readErr := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "gnupg", "gnupg-key-rsa2048-protected", "vector.json"))
	if readErr != nil {
		tb.Fatal(readErr)
	}

	var v map[string]json.RawMessage
	if err := json.Unmarshal(data, &v); err != nil {
		tb.Fatal(err)
	}

	var inputs map[string]string
	if err := json.Unmarshal(v["inputs"], &inputs); err != nil {
		tb.Fatal(err)
	}

	block, err := armor.Decode([]byte(inputs["key"]))
	if err != nil {
		tb.Fatal(err)
	}

	locked, err := ReadKey(block.Data)
	if err != nil {
		tb.Fatal(err)
	}

	k, err := locked.Unlock([]byte(inputs["passphrase"]))
	if err != nil {
		tb.Fatal(err)
	}

	if !k.Primary.isRSA() || len(k.Subkeys) != 1 {
		tb.Fatalf("vector key isn't an RSA primary with one subkey")
	}

	return k
}
