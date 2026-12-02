package eddsa_test

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
)

// ExampleSign signs a digest with a new key and verifies the signature.
func ExampleSign() {

	key, err := eddsa.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	digest := sha256.Sum256([]byte("signed data and trailer"))

	sig, err := eddsa.Sign(key.Seed, digest[:])
	if err != nil {
		panic(err)
	}

	fmt.Println(eddsa.Verify(key.Point, digest[:], sig))
	// Output: <nil>
}
