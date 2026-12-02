package pgptest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Node key expectations (row 7 of the failure-mode catalog).
const (
	// nodePrimaryFlags are a node key's primary flags: certify and sign.
	nodePrimaryFlags = 0x03
	// nodeSubkeyFlags are a node subkey's flags: both encryption flags.
	nodeSubkeyFlags = 0x0C
	// nodePassphrase locks the throwaway node keys the test generates.
	nodePassphrase = "a node passphrase" //nolint:gosec // G101: a throwaway test passphrase
)

// testNodeKeys generates file and folder node keys and checks their
// shape, their passphrase, and that they encrypt and sign.
func testNodeKeys(t *testing.T, impl Interface) {

	t.Helper()

	for _, aead := range []bool{false, true} {
		t.Run(fmt.Sprintf("aead=%t", aead), func(t *testing.T) {

			t.Parallel()

			key, err := impl.GenerateNodeKey([]byte(nodePassphrase), aead)
			if err != nil {
				t.Fatalf("GenerateNodeKey() error = %v", err)
			}

			checkNodeKeyShape(t, impl, key)
			checkNodeKeyPassphrase(t, impl, key)
			checkNodeKeyUse(t, impl, key, aead)
		})
	}
}

// checkNodeKeyShape checks a node key's versions, algorithms and flags.
func checkNodeKeyShape(t *testing.T, impl Interface, key []byte) {

	t.Helper()

	info, err := impl.ReadKey(key, []byte(nodePassphrase))
	if err != nil {
		t.Fatalf("ReadKey() error = %v", err)
	}

	checkNodeComponent(t, "primary", &info.Primary, packet.PublicKeyEdDSALegacy, nodePrimaryFlags)

	if len(info.Subkeys) != 1 {
		t.Fatalf("%d subkeys, want 1", len(info.Subkeys))
	}

	checkNodeComponent(t, "subkey", &info.Subkeys[0], packet.PublicKeyECDH, nodeSubkeyFlags)
}

// checkNodeComponent checks that a node key component is a valid v4 key
// of algorithm alg with flags.
func checkNodeComponent(t *testing.T, what string, c *ComponentInfo, alg packet.PublicKeyAlgorithm, flags uint8) {

	t.Helper()

	if c.Version != 4 || c.Algorithm != alg || c.Flags != flags || !c.Valid {
		t.Errorf("%s = %+v, want a valid v4 %s key with flags %#x", what, c, alg, flags)
	}
}

// checkNodeKeyPassphrase checks that a wrong passphrase doesn't unlock a
// node key, and that the error doesn't reveal it (row 14).
func checkNodeKeyPassphrase(t *testing.T, impl Interface, key []byte) {

	t.Helper()

	const wrong = "not the node passphrase"

	_, err := impl.ReadKey(key, []byte(wrong))
	checkError(t, "ReadKey() with a wrong passphrase", err, nameBadPassphrase)

	if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), nodePassphrase) {
		t.Errorf("ReadKey() error %q reveals a passphrase", err)
	}
}

// checkNodeKeyUse checks that a node key decrypts what is encrypted to
// it and verifies what it signs.
func checkNodeKeyUse(t *testing.T, impl Interface, key []byte, aead bool) {

	t.Helper()

	data := []byte("node key data")

	message, err := impl.Encrypt(&Encryption{
		Data:             data,
		Recipient:        key,
		AEAD:             aead,
		Signer:           key,
		SignerPassphrase: []byte(nodePassphrase),
	})
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	got, err := impl.Decrypt(&Decryption{Message: message, Key: key, Passphrase: []byte(nodePassphrase), Verifier: key})
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	if !bytes.Equal(got.Data, data) || got.Verification != nil {
		t.Errorf("Decrypt() = %q, verification %v, want %q, verified", got.Data, got.Verification, data)
	}
}
