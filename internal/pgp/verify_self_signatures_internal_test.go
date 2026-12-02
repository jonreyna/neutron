package pgp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestSelfSignatures changes a node key's self-signatures and checks
// what verifySelfSignatures makes of each change.
func TestSelfSignatures(t *testing.T) {

	t.Parallel()

	later := testNow().Add(2 * time.Hour)

	tests := []struct {
		name        string
		change      func(t *testing.T, k *Key)
		at          time.Time
		wantEncrypt error
		wantSign    error
	}{
		{name: "unchanged", change: func(*testing.T, *Key) {}},
		{name: "a revoked subkey doesn't encrypt", change: revokeSubkey, wantEncrypt: ErrKeyNotFound},
		{name: "a revoked key does nothing", change: revokeKey, wantEncrypt: ErrKeyNotFound, wantSign: ErrKeyNotFound},
		{name: "an expiring subkey encrypts before it expires", change: expireSubkey},
		{name: "an expired subkey doesn't encrypt", change: expireSubkey, at: later, wantEncrypt: ErrKeyNotFound},
		{name: "a changed binding binds nothing", change: tamperBinding, wantEncrypt: ErrKeyNotFound},
		{
			name:        "an unknown critical subpacket voids the certification",
			change:      criticalCertification,
			wantEncrypt: ErrKeyNotFound,
			wantSign:    ErrKeyNotFound,
		},
		{name: "a signing subkey with a back-signature signs", change: addBackSignedSubkey},
		{name: "a signing subkey without one doesn't", change: addUnsignedSubkey},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			k := newInternalNodeKey(t, false)
			tc.change(t, k)
			verifySelfSignatures(k)

			at := tc.at
			if at.IsZero() {
				at = testNow()
			}

			if _, err := k.EncryptionKey(at); !errors.Is(err, tc.wantEncrypt) {
				t.Errorf("EncryptionKey() error = %v, want %v", err, tc.wantEncrypt)
			}

			if _, err := k.SigningKey(at); !errors.Is(err, tc.wantSign) {
				t.Errorf("SigningKey() error = %v, want %v", err, tc.wantSign)
			}
		})
	}
}

// TestSigningSubkeyChoice checks that a signing subkey bound with a
// back-signature signs instead of the primary key, and one without
// loses its sign flag.
func TestSigningSubkeyChoice(t *testing.T) {

	t.Parallel()

	for _, back := range []bool{true, false} {
		k := newInternalNodeKey(t, false)
		if back {
			addBackSignedSubkey(t, k)
		} else {
			addUnsignedSubkey(t, k)
		}

		verifySelfSignatures(k)

		sub := k.Subkeys[len(k.Subkeys)-1]

		c, err := k.SigningKey(testNow())
		if err != nil {
			t.Fatal(err)
		}

		if want := back; (c == sub) != want || (sub.Flags&KeyFlagsSign != 0) != want {
			t.Errorf("back-signature %t: signing key is the subkey %t, subkey flags %#x", back, c == sub, sub.Flags)
		}
	}
}

// TestRevokedSubkeyStillDecrypts checks that a revoked subkey still
// decrypts what was encrypted to it before.
func TestRevokedSubkeyStillDecrypts(t *testing.T) {

	t.Parallel()

	k := newInternalNodeKey(t, false)

	sk, err := GenerateSessionKey(rand.Reader, packet.CipherAES256, noAEAD)
	if err != nil {
		t.Fatal(err)
	}

	pkesk, err := newPKESK(rand.Reader, sk, k.Subkeys[0])
	if err != nil {
		t.Fatal(err)
	}

	revokeSubkey(t, k)
	verifySelfSignatures(k)

	got, err := DecryptSessionKey(&Keyring{Keys: []*Key{k}}, appendPackets(t, pkesk))
	if err != nil || !slices.Equal(got.Key, sk.Key) {
		t.Fatalf("DecryptSessionKey() = %v, %v, want the session key", got, err)
	}
}

// selfSign returns a signature of type t by k's primary key over signed,
// with extra hashed subpackets, made one second after testNow() so it is
// the newest.
func selfSign(tb testing.TB, k *Key, t packet.SignatureType, signed []byte, extra ...packet.Subpacket) *packet.Signature {

	tb.Helper()

	created, err := unixTime(testNow().Add(time.Second))
	if err != nil {
		tb.Fatal(err)
	}

	sig := newSignature(k.Primary, t, created, extra...)
	if err := signSignature(k.Primary, sig, signed); err != nil {
		tb.Fatal(err)
	}

	return sig
}

// framed returns the framed keys of components, concatenated.
func framed(tb testing.TB, components ...*KeyComponent) []byte {

	tb.Helper()

	var out []byte

	for _, c := range components {
		f, err := framedKey(c.Public)
		if err != nil {
			tb.Fatal(err)
		}

		out = append(out, f...)
	}

	return out
}

// revokeSubkey adds a valid revocation to k's subkey.
func revokeSubkey(t *testing.T, k *Key) {

	t.Helper()

	sub := k.Subkeys[0]
	sub.Signatures = append(sub.Signatures, selfSign(t, k, packet.SignatureSubkeyRevocation, framed(t, k.Primary, sub)))
}

// revokeKey adds a valid revocation to k's primary key.
func revokeKey(t *testing.T, k *Key) {

	t.Helper()

	k.Primary.Signatures = append(k.Primary.Signatures, selfSign(t, k, packet.SignatureKeyRevocation, framed(t, k.Primary)))
}

// expireSubkey adds a newer binding that makes k's subkey expire an hour
// after it was created.
func expireSubkey(t *testing.T, k *Key) {

	t.Helper()

	sub := k.Subkeys[0]
	expiry := packet.Subpacket{Type: packet.SubpacketKeyExpirationTime, Data: binary.BigEndian.AppendUint32(nil, 3600)}
	flags := packet.Subpacket{Type: packet.SubpacketKeyFlags, Data: []byte{byte(KeyFlagsEncrypt)}}
	sub.Signatures = append(sub.Signatures,
		selfSign(t, k, packet.SignatureSubkeyBinding, framed(t, k.Primary, sub), flags, expiry))
}

// tamperBinding changes one octet of the signature in k's subkey
// binding.
func tamperBinding(t *testing.T, k *Key) {

	t.Helper()

	b := k.Subkeys[0].Signatures[0]
	b.Material = slices.Clone(b.Material)
	b.Material[len(b.Material)-1] ^= 1
}

// criticalCertification replaces k's User ID certification with one
// carrying a critical notation, which this package doesn't interpret.
func criticalCertification(t *testing.T, k *Key) {

	t.Helper()

	id := k.Identities[0]
	notation := packet.Subpacket{Type: packet.SubpacketNotationData, Critical: true, Data: []byte{0x80, 0, 0, 0, 0, 1, 0, 1, 'n', 'v'}}
	flags := packet.Subpacket{Type: packet.SubpacketKeyFlags, Data: []byte{byte(KeyFlagsCertify | KeyFlagsSign)}}
	id.Signatures = []*packet.Signature{
		selfSign(t, k, packet.SignaturePositiveCertification, slices.Concat(framed(t, k.Primary), framedUserID(id.UserID)),
			flags, notation),
	}
}

// addBackSignedSubkey adds an EdDSA signing subkey whose binding embeds
// its primary key binding signature.
func addBackSignedSubkey(t *testing.T, k *Key) {

	t.Helper()

	sub, created, signed := newSigningSubkey(t, k)

	back := newSignature(sub, packet.SignaturePrimaryKeyBinding, created)
	if err := signSignature(sub, back, signed); err != nil {
		t.Fatal(err)
	}

	body, err := back.AppendBody(nil)
	if err != nil {
		t.Fatal(err)
	}

	bindSigningSubkey(t, k, sub, signed, packet.Subpacket{Type: packet.SubpacketEmbeddedSignature, Data: body})
}

// addUnsignedSubkey adds an EdDSA signing subkey whose binding has no
// primary key binding signature.
func addUnsignedSubkey(t *testing.T, k *Key) {

	t.Helper()

	sub, _, signed := newSigningSubkey(t, k)
	bindSigningSubkey(t, k, sub, signed)
}

// newSigningSubkey returns a new EdDSA subkey created one second after
// testNow, with its creation time and the framed keys its bindings sign.
func newSigningSubkey(t *testing.T, k *Key) (*KeyComponent, uint32, []byte) {

	t.Helper()

	created, err := unixTime(testNow().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	sub, err := newPrimaryNodeKey(rand.Reader, created)
	if err != nil {
		t.Fatal(err)
	}

	sub.Public.Subkey = true

	return sub, created, framed(t, k.Primary, sub)
}

// bindSigningSubkey adds sub to k with a binding that flags it for
// signing and carries extra.
func bindSigningSubkey(t *testing.T, k *Key, sub *KeyComponent, signed []byte, extra ...packet.Subpacket) {

	t.Helper()

	flags := packet.Subpacket{Type: packet.SubpacketKeyFlags, Data: []byte{byte(KeyFlagsSign)}}
	subs := append([]packet.Subpacket{flags}, extra...)
	sub.Signatures = []*packet.Signature{selfSign(t, k, packet.SignatureSubkeyBinding, signed, subs...)}
	k.Subkeys = append(k.Subkeys, sub)
}
