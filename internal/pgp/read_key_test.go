package pgp_test

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestReadKeyErrors checks what ReadKey refuses.
func TestReadKeyErrors(t *testing.T) {

	t.Parallel()

	key := appendKey(t, newNodeKey(t, false).Public())
	packets := parse(t, key)

	sig, err := packet.Append(nil, packets[2])
	if err != nil {
		t.Fatal(err)
	}

	lit, err := packet.Append(nil, &packet.Literal{Format: 'b'})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{name: "nothing", data: nil, want: pgp.ErrMalformed},
		{name: "two keys", data: append(append([]byte(nil), key...), key...), want: pgp.ErrMalformed},
		{name: "a signature first", data: append(append([]byte(nil), sig...), key...), want: pgp.ErrMalformed},
		{name: "a literal packet", data: append(append([]byte(nil), key...), lit...), want: pgp.ErrMalformed},
		{name: "bad armor", data: []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!\n"), want: pgp.ErrMalformed},
		{name: "truncated", data: key[:len(key)-1], want: pgp.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := pgp.ReadKey(tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("ReadKey() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestGenerateNodeKeyErrors checks what GenerateNodeKey refuses.
func TestGenerateNodeKeyErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		p    pgp.NodeKeyParams
		want error
	}{
		{name: "no User ID", p: pgp.NodeKeyParams{Passphrase: []byte("p"), Time: testTime()}},
		{name: "no passphrase", p: pgp.NodeKeyParams{UserID: "u", Time: testTime()}},
		{name: "a time before 1970", p: pgp.NodeKeyParams{UserID: "u", Passphrase: []byte("p"), Time: time.Unix(-1, 0)}, want: pgp.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			k, err := pgp.GenerateNodeKey(rand.Reader, &tc.p)
			if err == nil || k != nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("GenerateNodeKey() = %v, %v, want an error matching %v", k, err, tc.want)
			}
		})
	}
}
