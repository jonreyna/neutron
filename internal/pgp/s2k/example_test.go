package s2k_test

import (
	"encoding/hex"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/s2k"
)

// ExampleDerive derives the AES-128 key of RFC 9580's AEAD-GCM sample
// (Appendix A.11.2) from the passphrase "password".
func ExampleDerive() {

	salt, _ := hex.DecodeString("E9D39785B2070008")
	spec := packet.S2K{Type: packet.S2KIteratedSalted, Hash: packet.HashSHA256, Salt: salt, Count: 0xFF}

	key, err := s2k.Derive(&spec, []byte("password"), 16)
	if err != nil {
		panic(err)
	}

	fmt.Printf("%X\n", key)
	// Output: 250281715BBA7828EF71EF64C4784753
}
