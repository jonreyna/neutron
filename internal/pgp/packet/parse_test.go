package packet

import (
	"bytes"
	"errors"
	"testing"
)

// withHeader returns body framed as a tag packet with an OpenPGP format
// header.
func withHeader(tb testing.TB, tag Tag, body []byte) []byte {

	tb.Helper()

	data, err := appendFormatHeader(nil, tag, len(body), FormatOpenPGP)
	if err != nil {
		tb.Fatal(err)
	}

	return append(data, body...)
}

// concat joins byte slices into a new one.
func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestParseErrors checks that broken packets return ErrMalformed and
// valid packets outside the scope return ErrUnsupported.
func TestParseErrors(t *testing.T) {

	t.Parallel()

	point := bytes.Repeat([]byte{0x11}, 32)
	edLegacy := concat([]byte{9, 0x2B, 6, 1, 4, 1, 0xDA, 0x47, 0x0F, 1, 1, 7, 0x40}, point)
	v4Ed := concat([]byte{4, 0, 0, 0, 1, byte(PublicKeyEdDSALegacy)}, edLegacy)
	v6Ed := concat([]byte{6, 0, 0, 0, 1, byte(PublicKeyEd25519), 0, 0, 0, 32}, point)
	iterated := concat([]byte{byte(S2KIteratedSalted), byte(HashSHA256)}, make([]byte, 8), []byte{0x60})
	argon2 := concat([]byte{byte(S2KArgon2)}, make([]byte, 16), []byte{1, 4, 21})

	tests := []struct {
		name    string
		tag     Tag
		body    []byte
		wantErr error
	}{
		{name: "v5 public key", tag: TagPublicKey, body: []byte{5, 0, 0, 0, 1, 27}, wantErr: ErrUnsupported},
		{name: "truncated public key", tag: TagPublicKey, body: []byte{4, 0, 0}, wantErr: ErrMalformed},
		{
			name: "v6 material length past the body", tag: TagPublicKey,
			body: []byte{6, 0, 0, 0, 1, 27, 0, 0, 0, 33, 1}, wantErr: ErrMalformed,
		},
		{name: "v6 public key with trailing octets", tag: TagPublicKey, body: concat(v6Ed, []byte{0}), wantErr: ErrMalformed},
		{
			name: "v4 secret key with an unknown algorithm", tag: TagSecretKey,
			body: []byte{4, 0, 0, 0, 1, 99, 0}, wantErr: ErrUnsupported,
		},
		{
			name: "v4 secret key with a truncated MPI", tag: TagSecretKey,
			body: concat([]byte{4, 0, 0, 0, 1, byte(PublicKeyEdDSALegacy)}, edLegacy[:20]), wantErr: ErrMalformed,
		},
		{
			name: "v4 secret key with a reserved OID length", tag: TagSecretKey,
			body: concat([]byte{4, 0, 0, 0, 1, byte(PublicKeyECDH), 0}), wantErr: ErrMalformed,
		},
		{
			name: "v4 secret key with a legacy cipher ID as usage", tag: TagSecretKey,
			body: concat(v4Ed, []byte{byte(CipherAES256)}), wantErr: ErrUnsupported,
		},
		{
			name: "v4 secret key with an unknown cipher", tag: TagSecretKey,
			body: concat(v4Ed, []byte{byte(S2KUsageCFB), 5}, iterated), wantErr: ErrUnsupported,
		},
		{
			name: "v4 secret key with Argon2 and CFB", tag: TagSecretKey,
			body:    concat(v4Ed, []byte{byte(S2KUsageCFB), byte(CipherAES256)}, argon2, make([]byte, 16)),
			wantErr: ErrMalformed,
		},
		{
			name: "v4 secret key with a reserved S2K type", tag: TagSecretKey,
			body: concat(v4Ed, []byte{byte(S2KUsageCFB), byte(CipherAES256), 2, 8}), wantErr: ErrUnsupported,
		},
		{
			name: "v4 secret key with zero Argon2 passes", tag: TagSecretKey,
			body: concat(v4Ed, []byte{byte(S2KUsageAEAD), byte(CipherAES256), byte(AEADOCB), byte(S2KArgon2)},
				make([]byte, 16), []byte{0, 4, 21}),
			wantErr: ErrMalformed,
		},
		{
			name: "v6 secret key with MalleableCFB", tag: TagSecretKey,
			body: concat(v6Ed, []byte{byte(S2KUsageMalleableCFB), 0}), wantErr: ErrMalformed,
		},
		{
			name: "v6 secret key with a wrong parameters length", tag: TagSecretKey,
			body:    concat(v6Ed, []byte{byte(S2KUsageCFB), 9, byte(CipherAES256), 11}, iterated, make([]byte, 16)),
			wantErr: ErrMalformed,
		},
		{
			name: "v6 secret key with a wrong S2K length", tag: TagSecretKey,
			body:    concat(v6Ed, []byte{byte(S2KUsageCFB), 29, byte(CipherAES256), 12}, iterated, make([]byte, 16)),
			wantErr: ErrMalformed,
		},
		{name: "v3 signature", tag: TagSignature, body: []byte{3, 5, 0}, wantErr: ErrUnsupported},
		{
			name: "hashed subpackets past the body", tag: TagSignature,
			body: []byte{4, 0, 22, 8, 0, 9, 1}, wantErr: ErrMalformed,
		},
		{
			name: "zero-length subpacket", tag: TagSignature,
			body: []byte{4, 0, 22, 8, 0, 1, 0, 0, 0, 0xF6, 0x22}, wantErr: ErrMalformed,
		},
		{
			name: "subpacket past its area", tag: TagSignature,
			body: []byte{4, 0, 22, 8, 0, 2, 5, 2, 0, 0, 0xF6, 0x22}, wantErr: ErrMalformed,
		},
		{name: "v4 one-pass signature", tag: TagOnePassSignature, body: []byte{4, 0, 8, 22}, wantErr: ErrUnsupported},
		{
			name: "v3 one-pass signature with trailing octets", tag: TagOnePassSignature,
			body: concat([]byte{3, 0, 8, 22}, make([]byte, 8), []byte{1, 0}), wantErr: ErrMalformed,
		},
		{name: "v4 PKESK", tag: TagPKESK, body: []byte{4, 0}, wantErr: ErrUnsupported},
		{name: "v6 PKESK with a fingerprint past the body", tag: TagPKESK, body: []byte{6, 21, 4, 1}, wantErr: ErrMalformed},
		{name: "v3 SEIPD", tag: TagSEIPD, body: []byte{3}, wantErr: ErrUnsupported},
		{name: "v2 SEIPD with a short salt", tag: TagSEIPD, body: []byte{2, 9, 3, 6, 1, 2}, wantErr: ErrMalformed},
		{name: "marker with the wrong body", tag: TagMarker, body: []byte("PGQ"), wantErr: ErrMalformed},
		{name: "literal file name past the body", tag: TagLiteral, body: []byte{'b', 9, 'a'}, wantErr: ErrMalformed},
		{name: "empty compressed packet", tag: TagCompressed, body: nil, wantErr: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := Parse(withHeader(t, tc.tag, tc.body)); !errors.Is(err, tc.wantErr) {
				t.Errorf("Parse() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestParseKeepsSubpacketEncoding checks that a subpacket written with a
// longer length encoding than needed serializes back the same way, since
// a v4 signature hashes its subpackets as encoded.
func TestParseKeepsSubpacketEncoding(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		hashedLen byte
		hashed    []byte
	}{
		{name: "shortest encoding", hashedLen: 6, hashed: []byte{5, 2, 0x55, 0xF9, 0x5F, 0x95}},
		{
			name: "5-octet length for a short subpacket", hashedLen: 10,
			hashed: []byte{0xFF, 0, 0, 0, 5, 2, 0x55, 0xF9, 0x5F, 0x95},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			body := concat([]byte{4, 0, 22, 8, 0, tc.hashedLen}, tc.hashed, []byte{0, 0, 0xF6, 0x22})
			data := withHeader(t, TagSignature, body)

			packets, err := Parse(data)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}

			again, err := Append(nil, packets[0])
			if err != nil {
				t.Fatalf("Append() error = %v", err)
			}

			if !bytes.Equal(again, data) {
				t.Errorf("Append() = %X, want %X", again, data)
			}
		})
	}
}
