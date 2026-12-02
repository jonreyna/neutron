package pgp

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// testNow returns the time the internal tests sign and check keys at.
func testNow() time.Time { return time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC) }

// TestDecryptStructure seals hand-built packet sequences and checks what
// Decrypt makes of each.
func TestDecryptStructure(t *testing.T) {

	t.Parallel()

	key := newInternalNodeKey(t, false)
	signer, err := key.SigningKey(testNow())
	if err != nil {
		t.Fatal(err)
	}

	lit := &packet.Literal{Format: 'b', Data: []byte("data")}
	other := &packet.Literal{Format: 'b', Data: []byte("other")}
	sig := mustSign(t, signer, []byte("data"))
	ops := &packet.OnePassSignature{Version: opsV3, Type: sig.Type, Hash: sig.Hash, Algorithm: sig.Algorithm,
		KeyID: signer.KeyID(), Nested: opsLast}

	tests := []struct {
		name    string
		inner   []packet.Interface
		wantErr error
		wantVer error
	}{
		{name: "a literal alone is unsigned", inner: []packet.Interface{lit}, wantVer: ErrUnsigned},
		{name: "a one-pass signed literal verifies", inner: []packet.Interface{ops, lit, sig}},
		{name: "a prefixed signature verifies", inner: []packet.Interface{sig, lit}},
		{name: "a signature over other data is bad", inner: []packet.Interface{ops, other, sig}, wantVer: ErrBadSignature},
		{name: "no literal", inner: []packet.Interface{sig}, wantErr: ErrMalformed},
		{name: "two literals", inner: []packet.Interface{lit, other}, wantErr: ErrMalformed},
		{name: "one-pass signatures without signatures", inner: []packet.Interface{ops, lit}, wantErr: ErrMalformed},
		{name: "a key in a message", inner: []packet.Interface{key.Primary.Public, lit}, wantErr: ErrMalformed},
		{name: "nested compression", inner: []packet.Interface{compressed(t, compressed(t, lit))}, wantErr: ErrMalformed},
		{name: "compressed contents", inner: []packet.Interface{compressed(t, ops, lit, sig)}},
	}

	sk, err := GenerateSessionKey(rand.Reader, packet.CipherAES256, packet.AEADGCM)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			seipd := sealed(t, sk, appendPackets(t, tc.inner...))

			msg, err := Decrypt(appendPackets(t, seipd), &Decryption{
				SessionKey: sk,
				Verifiers:  &Keyring{Keys: []*Key{key}},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decrypt() error = %v, want %v", err, tc.wantErr)
			}

			if err == nil && !errors.Is(msg.Verification, tc.wantVer) {
				t.Errorf("Verification = %v, want %v", msg.Verification, tc.wantVer)
			}
		})
	}
}

// TestDecryptOuterStructure checks the packets around the SEIPD packet.
func TestDecryptOuterStructure(t *testing.T) {

	t.Parallel()

	sk, err := GenerateSessionKey(rand.Reader, packet.CipherAES256, noAEAD)
	if err != nil {
		t.Fatal(err)
	}

	seipd := sealed(t, sk, appendPackets(t, &packet.Literal{Format: 'b'}))

	tests := []struct {
		name    string
		packets []packet.Interface
		want    error
	}{
		{name: "a SEIPD packet alone", packets: []packet.Interface{seipd}},
		{name: "a marker and padding are skipped", packets: []packet.Interface{&packet.Marker{}, &packet.Padding{Data: []byte{0}}, seipd}},
		{name: "padding after the SEIPD packet", packets: []packet.Interface{seipd, &packet.Padding{Data: []byte{0}}}, want: ErrMalformed},
		{name: "a password ESK is skipped", packets: []packet.Interface{&packet.Opaque{PacketTag: packet.TagSKESK, Body: []byte{4}}, seipd}},
		{name: "SED is unsupported", packets: []packet.Interface{&packet.Opaque{PacketTag: packet.TagSED, Body: []byte{0}}}, want: ErrUnsupported},
		{name: "no SEIPD packet", packets: []packet.Interface{&packet.Marker{}}, want: ErrMalformed},
		{name: "a literal outside", packets: []packet.Interface{&packet.Literal{Format: 'b'}, seipd}, want: ErrMalformed},
		{name: "two SEIPD packets", packets: []packet.Interface{seipd, seipd}, want: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := Decrypt(appendPackets(t, tc.packets...), &Decryption{SessionKey: sk}); !errors.Is(err, tc.want) {
				t.Fatalf("Decrypt() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestDecryptLimitsDecompression checks that a message whose
// compressed contents expand past 64 MiB is refused (row 15 of the
// failure-mode catalog).
func TestDecryptLimitsDecompression(t *testing.T) {

	t.Parallel()

	sk, err := GenerateSessionKey(rand.Reader, packet.CipherAES256, packet.AEADGCM)
	if err != nil {
		t.Fatal(err)
	}

	// The limit is 64 MiB; the Literal Data packet's header puts this
	// one just past it. The size is spelled out, not taken from
	// maxDecompressed, so raising the limit fails the test.
	bomb := compressed(t, &packet.Literal{Format: 'b', Data: make([]byte, 64<<20)})

	seipd := sealed(t, sk, appendPackets(t, bomb))

	if _, err := Decrypt(appendPackets(t, seipd), &Decryption{SessionKey: sk}); !errors.Is(err, deflate.ErrTooLarge) {
		t.Fatalf("Decrypt() error = %v, want deflate.ErrTooLarge", err)
	}
}

// TestDecryptPairsVersions checks that a v3 PKESK isn't used for a v2
// SEIPD packet, as RFC 9580 §10.3.2.1 requires.
func TestDecryptPairsVersions(t *testing.T) {

	t.Parallel()

	key := newInternalNodeKey(t, true)

	sk, err := GenerateSessionKey(rand.Reader, packet.CipherAES256, packet.AEADGCM)
	if err != nil {
		t.Fatal(err)
	}

	v3 := &SessionKey{Cipher: sk.Cipher, AEAD: noAEAD, Key: sk.Key}

	pkesk, err := newPKESK(rand.Reader, v3, key.Subkeys[0])
	if err != nil {
		t.Fatal(err)
	}

	seipd := sealed(t, sk, appendPackets(t, &packet.Literal{Format: 'b'}))

	_, err = Decrypt(appendPackets(t, pkesk, seipd), &Decryption{Keys: &Keyring{Keys: []*Key{key}}})
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Decrypt() error = %v, want ErrKeyNotFound", err)
	}
}

// newInternalNodeKey returns a new unlocked node key.
func newInternalNodeKey(tb testing.TB, aead bool) *Key {

	tb.Helper()

	k, err := GenerateNodeKey(rand.Reader, &NodeKeyParams{UserID: "Drive key", Passphrase: []byte("p"), AEAD: aead, Time: testNow()})
	if err != nil {
		tb.Fatalf("GenerateNodeKey() error = %v", err)
	}

	return k
}

// mustSign returns c's binary signature over data.
func mustSign(tb testing.TB, c *KeyComponent, data []byte) *packet.Signature {

	tb.Helper()

	sig, err := signData(c, packet.SignatureBinary, data, testNow())
	if err != nil {
		tb.Fatal(err)
	}

	return sig
}

// compressed returns a ZLIB Compressed Data packet holding packets.
func compressed(tb testing.TB, packets ...packet.Interface) *packet.Compressed {

	tb.Helper()

	data, err := deflate.Compress(packet.CompressionZLIB, appendPackets(tb, packets...))
	if err != nil {
		tb.Fatal(err)
	}

	return &packet.Compressed{Algorithm: packet.CompressionZLIB, Data: data}
}

// appendPackets serializes packets.
func appendPackets(tb testing.TB, packets ...packet.Interface) []byte {

	tb.Helper()

	var out []byte

	for _, p := range packets {
		var err error
		if out, err = packet.Append(out, p); err != nil {
			tb.Fatal(err)
		}
	}

	return out
}

// sealed encrypts inner with sk into a SEIPD packet, as Encrypt does.
func sealed(tb testing.TB, sk *SessionKey, inner []byte) *packet.SEIPD {

	tb.Helper()

	b, err := appendSEIPD(nil, rand.Reader, sk, [][]byte{inner})
	if err != nil {
		tb.Fatal(err)
	}

	packets, err := packet.Parse(b)
	if err != nil {
		tb.Fatal(err)
	}

	p, ok := packets[0].(*packet.SEIPD)
	if !ok || len(packets) != 1 {
		tb.Fatalf("appendSEIPD() wrote %d packets, first %T, want one SEIPD", len(packets), packets[0])
	}

	return p
}
