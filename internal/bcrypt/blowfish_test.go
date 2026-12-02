package bcrypt

import (
	"encoding/binary"
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// blowfishInputs holds the inputs of a blowfish vector.json.
type blowfishInputs struct {
	// KeyHex is the hex-encoded Blowfish key.
	KeyHex string `json:"key_hex"`
	// PlaintextHex is the hex-encoded 8-byte plaintext block.
	PlaintextHex string `json:"plaintext_hex"`
}

// blowfishExpected holds the expected output of a blowfish vector.json.
type blowfishExpected struct {
	// CiphertextHex is the hex-encoded 8-byte ciphertext block.
	CiphertextHex string `json:"ciphertext_hex"`
}

// TestBlowfishVectors checks the internal Blowfish cipher against Schneier's
// published test vectors.
func TestBlowfishVectors(t *testing.T) {

	t.Parallel()

	for _, vec := range vectortest.Load(t, "blowfish") {
		t.Run(vec.ID, func(t *testing.T) {

			t.Parallel()

			var in blowfishInputs
			var want blowfishExpected
			vec.Decode(t, &in, &want)

			key := vectortest.Hex(t, in.KeyHex)
			pt := vectortest.Hex(t, in.PlaintextHex)
			wantCT := vectortest.Hex(t, want.CiphertextHex)

			state := newBlowfish(key)
			defer state.clear()

			block := [2]uint32{
				binary.BigEndian.Uint32(pt[:4]),
				binary.BigEndian.Uint32(pt[4:]),
			}
			state.encrypt(&block)

			var got [8]byte
			binary.BigEndian.PutUint32(got[:4], block[0])
			binary.BigEndian.PutUint32(got[4:], block[1])

			if got != [8]byte(wantCT) {
				t.Fatalf("ciphertext = %X, want %X", got, wantCT)
			}
		})
	}
}
