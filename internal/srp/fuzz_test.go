package srp

import "testing"

// FuzzVerifyModulus feeds arbitrary inputs to VerifyModulus to ensure no
// panics and that every accepted modulus has the expected byte length.
func FuzzVerifyModulus(f *testing.F) {

	f.Add([]byte(testModulusTwo))
	f.Add([]byte(testModulusTwo + "trailing"))
	f.Add([]byte("-----BEGIN PGP SIGNED MESSAGE-----\n\nabc\n-----END PGP SIGNATURE-----"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {

		mod, err := VerifyModulus(data)
		if err != nil {
			return
		}

		if len(mod) != ModulusBytes {
			t.Fatalf("accepted modulus of %d bytes, want %d", len(mod), ModulusBytes)
		}
	})
}

// FuzzParseModulus feeds arbitrary raw byte slices to parseModulus to
// ensure no panics and that every accepted modulus satisfies all safety
// invariants.
func FuzzParseModulus(f *testing.F) {

	if valid, err := VerifyModulus([]byte(testModulusTwo)); err == nil {
		f.Add(valid)
	}

	f.Add(make([]byte, ModulusBytes))
	f.Add([]byte{3})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {

		n, err := parseModulus(data)
		if err != nil {
			return
		}

		if n.BitLen() != ModulusBits {
			t.Fatalf("accepted modulus of %d bits, want %d", n.BitLen(), ModulusBits)
		}

		if n.Bit(0) != 1 || n.Bit(1) != 1 || n.Bit(2) != 0 {
			t.Fatal("accepted modulus not congruent to 3 mod 8")
		}
	})
}
