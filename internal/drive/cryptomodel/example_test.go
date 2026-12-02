package cryptomodel_test

import (
	"fmt"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// ExampleValidateName shows how Proton Drive cross-client filename rules
// accept printable punctuation while rejecting path and Unicode hazards.
func ExampleValidateName() {

	fmt.Println(cryptomodel.ValidateName("report: 2026.pdf") == nil)
	fmt.Println(cryptomodel.ValidateName("bad/name") == nil)
	fmt.Println(cryptomodel.ValidateName("trailing.") == nil)
	// Output:
	// true
	// false
	// false
}

// ExampleComputeVerifierToken demonstrates computing Proton's base64 XOR
// verifier token for a short ciphertext zero-padded to 32 bytes.
func ExampleComputeVerifierToken() {

	code := make([]byte, cryptomodel.VerifierCodeSize)
	token, err := cryptomodel.ComputeVerifierToken(code, []byte("hi"))
	if err != nil {
		panic(err)
	}

	fmt.Println(token)
	// Output:
	// aGkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
}

// ExampleEncodeXAttr shows the canonical Proton Drive XAttr JSON format
// for an empty file.
func ExampleEncodeXAttr() {

	raw, err := cryptomodel.EncodeXAttr(&cryptomodel.XAttr{
		ModificationTime:    time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC),
		HasModificationTime: true,
		Size:                0,
		HasSize:             true,
		BlockSizes:          []int64{},
		SHA1:                cryptomodel.EmptyFileSHA1,
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(string(raw))
	// Output:
	// {"Common":{"ModificationTime":"2026-12-01T12:00:00.000Z","Size":0,"BlockSizes":[],"Digests":{"SHA1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}}
}
