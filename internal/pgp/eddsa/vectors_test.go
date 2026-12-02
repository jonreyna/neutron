package eddsa_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// eddsaInputs is the inputs object of an eddsa-legacy vector.
type eddsaInputs struct {
	// Key is the armored public key, or throwaway secret key, that made
	// the signature.
	Key string `json:"key"`
	// Data is the signed data.
	Data string `json:"data"`
	// Signature is the armored detached signature.
	Signature string `json:"signature"`
}

// eddsaExpected is the expected object of an eddsa-legacy vector.
type eddsaExpected struct {
	// HashedHex is the data and hash trailer, when the source gives it.
	HashedHex string `json:"hashed_hex"`
	// DigestHex is the signed digest, when the source gives it.
	DigestHex string `json:"digest_hex"`
	// Valid says whether the signature verifies.
	Valid bool `json:"valid"`
}

// signer is an EdDSALegacy key from a vector.
type signer struct {
	// point is the public point.
	point []byte
	// seed is the secret seed's MPI magnitude, or nil for a public key.
	seed []byte
}

// TestVectors verifies every eddsa-legacy vector's signature and, when
// the vector has the secret key, signs the same digest again and checks
// that R and S are identical: Ed25519 is deterministic.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "eddsa-legacy") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   eddsaInputs
				want eddsaExpected
			)

			v.Decode(t, &in, &want)

			sig := parseSignature(t, in.Signature)
			key := findSigner(t, in.Key, issuerOf(t, sig))
			digest := digestOf(t, sig, []byte(in.Data), &want)

			parsed := signatureOf(t, sig)

			if err := eddsa.Verify(key.point, digest, parsed); want.Valid != (err == nil) {
				t.Fatalf("Verify() error = %v, want valid %v", err, want.Valid)
			}

			flipped := bytes.Clone(digest)
			flipped[0] ^= 1

			if err := eddsa.Verify(key.point, flipped, parsed); !errors.Is(err, eddsa.ErrBadSignature) {
				t.Errorf("Verify(another digest) error = %v, want %v", err, eddsa.ErrBadSignature)
			}

			if key.seed == nil {
				return
			}

			again, err := eddsa.Sign(key.seed, digest)
			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(again, parsed) {
				t.Errorf("Sign() = %+v, want %+v", again, parsed)
			}
		})
	}
}

// digestOf hashes data and the signature's trailer, checking the
// intermediate values the vector gives and the signature's hash prefix.
func digestOf(t *testing.T, sig *packet.Signature, data []byte, want *eddsaExpected) []byte {

	t.Helper()

	if sig.Type != packet.SignatureBinary {
		t.Fatalf("signature type %s, want a binary signature", sig.Type)
	}

	hashed, err := sig.AppendHashTrailer(bytes.Clone(data))
	if err != nil {
		t.Fatal(err)
	}

	if want.HashedHex != "" && !bytes.Equal(hashed, vectortest.Hex(t, want.HashedHex)) {
		t.Errorf("hashed data = %X, want %s", hashed, want.HashedHex)
	}

	h, err := sig.Hash.New()
	if err != nil {
		t.Fatal(err)
	}

	h.Write(hashed)
	digest := h.Sum(nil)

	if want.DigestHex != "" && !bytes.Equal(digest, vectortest.Hex(t, want.DigestHex)) {
		t.Errorf("digest = %X, want %s", digest, want.DigestHex)
	}

	if !bytes.Equal(digest[:2], sig.HashPrefix[:]) {
		t.Errorf("digest starts %X, the signature's hash prefix is %X", digest[:2], sig.HashPrefix)
	}

	return digest
}

// parseSignature returns the one signature in an armored block.
func parseSignature(t *testing.T, armored string) *packet.Signature {

	t.Helper()

	packets := parseArmored(t, armored)

	sig, ok := packets[0].(*packet.Signature)
	if !ok || len(packets) != 1 {
		t.Fatalf("want one signature packet, got %d packets", len(packets))
	}

	return sig
}

// issuerOf returns the Key ID the signature names, from an Issuer
// Fingerprint or Issuer Key ID subpacket.
func issuerOf(t *testing.T, sig *packet.Signature) []byte {

	t.Helper()

	for _, sub := range slices.Concat(sig.Hashed, sig.Unhashed) {
		if sub.Type == packet.SubpacketIssuerKeyID {
			return sub.Data
		}

		if sub.Type == packet.SubpacketIssuerFingerprint {
			return sub.Data[len(sub.Data)-8:]
		}
	}

	t.Fatal("the signature names no issuer")

	return nil
}

// findSigner returns the EdDSALegacy key or subkey with the Key ID id.
func findSigner(t *testing.T, armored string, id []byte) *signer {

	t.Helper()

	for _, p := range parseArmored(t, armored) {
		var seed []byte

		pub, ok := p.(*packet.PublicKey)
		if secret, isSecret := p.(*packet.SecretKey); isSecret {
			pub, ok = &secret.Public, true
			seed = readMPI(t, secret.Secret)
		}

		if !ok {
			continue
		}

		keyID, err := pub.KeyID()
		if err != nil {
			t.Fatal(err)
		}

		if pub.Algorithm != packet.PublicKeyEdDSALegacy || !bytes.Equal(keyID, id) {
			continue
		}

		m, _, err := packet.ParseKeyMaterial(pub.Algorithm, pub.Material)
		if err != nil {
			t.Fatal(err)
		}

		return &signer{point: m.MPIs[0].Bytes, seed: seed}
	}

	t.Fatalf("found no EdDSALegacy key %X", id)

	return nil
}

// signatureOf returns a Signature packet's R and S.
func signatureOf(t *testing.T, sig *packet.Signature) *eddsa.Signature {

	t.Helper()

	mpis, err := sig.MPIs()
	if err != nil {
		t.Fatal(err)
	}

	return &eddsa.Signature{R: mpis[0], S: mpis[1]}
}

// parseArmored decodes and parses an armored block.
func parseArmored(t *testing.T, armored string) []packet.Interface {

	t.Helper()

	block, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatal(err)
	}

	packets, err := packet.Parse(block.Data)
	if err != nil {
		t.Fatal(err)
	}

	return packets
}

// readMPI returns the magnitude of the MPI at the start of b.
func readMPI(t *testing.T, b []byte) []byte {

	t.Helper()

	n := (int(binary.BigEndian.Uint16(b)) + 7) / 8
	if len(b) < 2+n {
		t.Fatalf("MPI of %d octets needs %d", len(b)-2, n)
	}

	return b[2 : 2+n]
}
