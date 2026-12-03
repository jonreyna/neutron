package pkcs1_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/pkcs1"
)

// ExampleVerify checks a PKCS #1 v1.5 signature, given as an OpenPGP
// MPI's magnitude, against a key read from its n and e.
func ExampleVerify() {

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	digest := sha256.Sum256([]byte("hello"))

	sig, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}

	pub, err := pkcs1.ParsePublic(priv.N.Bytes(), []byte{1, 0, 1})
	if err != nil {
		panic(err)
	}

	fmt.Println(pkcs1.Verify(pub, crypto.SHA256, digest[:], sig))
	fmt.Println(pkcs1.Verify(pub, crypto.SHA256, digest[:1], sig) != nil)
	// Output:
	// <nil>
	// true
}
