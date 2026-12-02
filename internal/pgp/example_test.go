package pgp_test

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ExampleGenerateNodeKey makes a folder node key and shows what its
// self-signatures say.
func ExampleGenerateNodeKey() {

	key, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "Drive key",
		Passphrase: []byte("node passphrase"),
		Time:       time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(key.Primary.Public.Algorithm, key.Primary.Flags == pgp.KeyFlagsCertify|pgp.KeyFlagsSign)
	fmt.Println(key.Subkeys[0].Public.Algorithm, key.Subkeys[0].Flags == pgp.KeyFlagsEncrypt)
	// Output:
	// EdDSALegacy true
	// ECDH true
}

// ExampleEncrypt encrypts and signs a message to a file node key, with
// AEAD, and decrypts it again.
func ExampleEncrypt() {

	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

	key, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "Drive key",
		Passphrase: []byte("node passphrase"),
		AEAD:       true,
		Time:       now,
	})
	if err != nil {
		panic(err)
	}

	message, err := pgp.Encrypt(rand.Reader, []byte("hello, Drive"), &pgp.Encryption{
		Recipients: []*pgp.Key{key.Public()},
		AEAD:       true,
		Signer:     key,
		Time:       now,
	})
	if err != nil {
		panic(err)
	}

	kr := &pgp.Keyring{Keys: []*pgp.Key{key}}

	msg, err := pgp.Decrypt(message, &pgp.Decryption{Keys: kr, Verifiers: kr})
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s, %s, verified: %t\n", msg.Literal.Data, msg.SessionKey.AEAD, msg.Verification == nil)
	// Output: hello, Drive, GCM, verified: true
}

// ExampleSignDetached signs data and checks the signature.
func ExampleSignDetached() {

	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

	key, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "Drive key",
		Passphrase: []byte("node passphrase"),
		Time:       now,
	})
	if err != nil {
		panic(err)
	}

	data := []byte("manifest")

	sig, err := pgp.SignDetached(key, data, packet.SignatureBinary, now)
	if err != nil {
		panic(err)
	}

	kr := &pgp.Keyring{Keys: []*pgp.Key{key.Public()}}
	fmt.Println(pgp.VerifyDetached(kr, data, sig))
	fmt.Println(pgp.VerifyDetached(kr, []byte("changed"), sig) != nil)
	// Output:
	// <nil>
	// true
}
