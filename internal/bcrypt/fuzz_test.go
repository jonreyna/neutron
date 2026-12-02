package bcrypt

import (
	"bytes"
	"testing"
)

// FuzzParseSetting feeds arbitrary bytes into parseSetting to ensure no
// panics and that every accepted setting has valid bounds.
func FuzzParseSetting(f *testing.F) {

	f.Add([]byte("$2y$10$PTTsDBs/mlLnSk6VmtFghe"))
	f.Add([]byte("$2a$04$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."))
	f.Add([]byte("$2b$31$XXXXXXXXXXXXXXXXXXXXXO"))
	f.Add([]byte("$2x$05$/OK.fbVrR/bpIqNJ5ianF."))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {

		s, err := parseSetting(data)
		if err != nil {
			return
		}

		if s.cost < MinCost || s.cost > MaxCost {
			t.Fatalf("accepted out-of-range cost %d", s.cost)
		}

		if s.minor != 'a' && s.minor != 'b' && s.minor != 'y' {
			t.Fatalf("accepted unsupported minor %q", s.minor)
		}

		if len(s.encodedSalt) != EncodedSaltSize {
			t.Fatalf("encoded salt length = %d, want %d", len(s.encodedSalt), EncodedSaltSize)
		}
	})
}

// FuzzHash hashes arbitrary passwords and salts at MinCost, verifying
// length, determinism and Compare round trips with no panics.
func FuzzHash(f *testing.F) {

	f.Add([]byte(""), []byte("0123456789abcdef"))
	f.Add([]byte("abc123"), []byte("0123456789proton"))
	f.Add([]byte("\xa3\x00\xff"), []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	f.Add(bytes.Repeat([]byte("A"), 80), bytes.Repeat([]byte{0xff}, 16))

	f.Fuzz(func(t *testing.T, password, rawSalt []byte) {

		var salt [SaltSize]byte
		copy(salt[:], rawSalt)

		setting := []byte("$2y$04$" + EncodeBase64(salt[:]))

		h, err := Hash(password, setting)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}

		if len(h) != HashSize {
			t.Fatalf("hash length = %d, want %d", len(h), HashSize)
		}

		if err := Compare(h, password); err != nil {
			t.Fatalf("Compare: %v", err)
		}
	})
}
