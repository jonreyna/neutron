package cryptomodeltest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// signatureTypePlaintext holds line endings, so a text signature (which
// canonicalizes them) and a binary one cover different bytes.
const signatureTypePlaintext = "first line\nsecond line\r\nthird line\n"

// testSignatureTypes checks failure-mode row 6: every detached signature
// the model writes (node passphrase, content key, block and manifest) is a
// binary signature (type 0x00), as Proton's clients expect. A text
// signature still verifies under our own code, because a verifier follows
// the type the signature names, so only a type check catches it.
func testSignatureTypes(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	fileNode, ck := newFileKeyAndContentKey(t, impl, fx)

	block, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  []byte(signatureTypePlaintext),
		NodeKey:    fileNode.Key,
		ContentKey: ck.SessionKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}

	manifest, err := impl.SignManifest([][]byte{block.Digest}, fx.addressKey)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "node passphrase signature", raw: unarmorSignature(t, fileNode.ArmoredPassphraseSignature)},
		{name: "content key signature", raw: unarmorSignature(t, ck.ArmoredSignature)},
		{name: "block signature", raw: decryptBlockSignature(t, block.EncSignature, fileNode.Key)},
		{name: "manifest signature", raw: unarmorSignature(t, manifest)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := signatureType(t, tc.raw); got != packet.SignatureBinary {
				t.Fatalf("signature type = %v, want %v", got, packet.SignatureBinary)
			}
		})
	}
}

// unarmorSignature returns the packets of an armored detached signature.
func unarmorSignature(t *testing.T, armored string) []byte {

	t.Helper()

	b, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}

	if b.Type != armor.TypeSignature {
		t.Fatalf("armor type = %q, want %q", b.Type, armor.TypeSignature)
	}

	return b.Data
}

// decryptBlockSignature decrypts a block's encrypted signature with the
// file's node key and returns the signature packets inside.
func decryptBlockSignature(t *testing.T, armored string, nodeKey *pgp.Key) []byte {

	t.Helper()

	msg, err := pgp.Decrypt([]byte(armored), &pgp.Decryption{Keys: &pgp.Keyring{Keys: []*pgp.Key{nodeKey}}})
	if err != nil {
		t.Fatalf("decrypt block signature: %v", err)
	}

	return msg.Literal.Data
}

// signatureType returns the type of the one Signature packet in raw.
func signatureType(t *testing.T, raw []byte) packet.SignatureType {

	t.Helper()

	pkts, err := packet.Parse(raw)
	if err != nil {
		t.Fatalf("packet.Parse: %v", err)
	}

	if len(pkts) != 1 {
		t.Fatalf("got %d packets, want 1 signature", len(pkts))
	}

	sig, ok := pkts[0].(*packet.Signature)
	if !ok {
		t.Fatalf("packet is %T, want *packet.Signature", pkts[0])
	}

	return sig.Type
}
