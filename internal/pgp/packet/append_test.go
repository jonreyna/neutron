package packet

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/jonreyna/neutron/internal/testutil"
)

// newSamplePackets returns one packet of every type this package
// interprets, covering each version, with field values chosen to cross
// encoding boundaries.
func newSamplePackets() []Interface {

	x25519 := bytes.Repeat([]byte{0x11}, 32)
	// The Ed25519Legacy OID with its length, then a 263-bit MPI: 0x40 and
	// the 32-octet point.
	edLegacy := append([]byte{9, 0x2B, 6, 1, 4, 1, 0xDA, 0x47, 0x0F, 1, 1, 7, 0x40}, x25519...)

	return []Interface{
		&PublicKey{Version: 4, Created: 0x53F35F0B, Algorithm: PublicKeyEdDSALegacy, Material: edLegacy},
		&PublicKey{Subkey: true, Version: 6, Created: 1, Algorithm: PublicKeyX25519, Material: x25519},
		&SecretKey{
			Public: PublicKey{Version: 4, Created: 2, Algorithm: PublicKeyEdDSALegacy, Material: edLegacy},
			Usage:  S2KUsageCFB, Cipher: CipherAES256,
			S2K: S2K{Type: S2KIteratedSalted, Hash: HashSHA256, Salt: bytes.Repeat([]byte{7}, 8), Count: 0x60},
			IV:  bytes.Repeat([]byte{8}, 16), Secret: []byte{1, 2, 3},
		},
		&SecretKey{
			Public: PublicKey{Subkey: true, Version: 4, Created: 3, Algorithm: PublicKeyX25519, Material: x25519},
			Usage:  S2KUsageNone, Secret: []byte{0, 8, 0xFF, 0, 0xFF},
		},
		&SecretKey{
			Public: PublicKey{Version: 6, Created: 4, Algorithm: PublicKeyEd25519, Material: x25519},
			Usage:  S2KUsageAEAD, Cipher: CipherAES256, AEAD: AEADOCB,
			S2K: S2K{
				Type: S2KArgon2, Salt: bytes.Repeat([]byte{9}, 16), Passes: 1, Parallelism: 4, MemoryExponent: 21,
			},
			IV: bytes.Repeat([]byte{10}, 15), Secret: bytes.Repeat([]byte{11}, 48),
		},
		&SecretKey{
			Public: PublicKey{Version: 6, Created: 5, Algorithm: PublicKeyEd25519, Material: x25519},
			Usage:  S2KUsageCFB, Cipher: CipherAES128,
			S2K: S2K{Type: S2KSalted, Hash: HashSHA512, Salt: bytes.Repeat([]byte{12}, 8)},
			IV:  bytes.Repeat([]byte{13}, 16), Secret: []byte{14},
		},
		&Signature{
			Version: 4, Type: SignatureBinary, Algorithm: PublicKeyEdDSALegacy, Hash: HashSHA256,
			Hashed: []Subpacket{
				{Type: SubpacketCreationTime, Data: []byte{0x55, 0xF9, 0x5F, 0x95}},
				{Type: SubpacketKeyFlags, Critical: true, Data: []byte{3}},
				{Type: SubpacketNotationData, Data: bytes.Repeat([]byte{'n'}, 300)},
			},
			Unhashed:   []Subpacket{{Type: SubpacketIssuerKeyID, Data: bytes.Repeat([]byte{0xCD}, 8)}},
			HashPrefix: [2]byte{0xF6, 0x22},
			Material:   []byte{0, 1, 1, 0, 1, 1},
		},
		&Signature{
			Version: 6, Type: SignatureDirectKey, Algorithm: PublicKeyEd25519, Hash: HashSHA512,
			Hashed:     []Subpacket{{Type: SubpacketIssuerFingerprint, Data: append([]byte{6}, x25519...)}},
			HashPrefix: [2]byte{0xAD, 0x28}, Salt: bytes.Repeat([]byte{0x10}, 32),
			Material: bytes.Repeat([]byte{0x20}, 64),
		},
		&OnePassSignature{
			Version: 3, Type: SignatureText, Hash: HashSHA256, Algorithm: PublicKeyEdDSALegacy,
			KeyID: bytes.Repeat([]byte{1}, 8), Nested: 1,
		},
		&OnePassSignature{
			Version: 6, Type: SignatureBinary, Hash: HashSHA512, Algorithm: PublicKeyEd25519,
			Salt: bytes.Repeat([]byte{2}, 32), Fingerprint: bytes.Repeat([]byte{3}, 32),
		},
		&PKESK{Version: 3, KeyID: bytes.Repeat([]byte{4}, 8), Algorithm: PublicKeyECDH, Fields: []byte{0, 1, 1, 2, 9, 9}},
		&PKESK{
			Version: 6, KeyVersion: 4, Fingerprint: bytes.Repeat([]byte{5}, 20),
			Algorithm: PublicKeyX25519, Fields: x25519,
		},
		&PKESK{Version: 6, Algorithm: PublicKeyX25519, Fields: x25519},
		&SEIPD{Version: 1, Data: bytes.Repeat([]byte{6}, 40)},
		&SEIPD{
			Version: 2, Cipher: CipherAES256, AEAD: AEADGCM, ChunkSize: 16,
			Salt: bytes.Repeat([]byte{7}, 32), Data: bytes.Repeat([]byte{8}, 1500),
		},
		&Compressed{Algorithm: CompressionZLIB, Data: []byte{0x78, 0x9C, 3, 0}},
		&Literal{Format: 'b', FileName: []byte("notes.txt"), Date: 1_700_000_000, Data: []byte("hello")},
		&Literal{Format: 'u', FileName: []byte{}, Data: []byte{}},
		&UserID{ID: "Jon Example <jon@example.com>"},
		&Marker{},
		&Padding{Data: make([]byte, 32)},
		&Opaque{PacketTag: TagSKESK, Body: []byte{4, 9, 3, 8}},
		&Opaque{PacketTag: 60, Body: []byte("experimental")},
	}
}

// TestRoundTrip checks that every packet type survives Append and Parse
// in both header formats, and in Partial Body Lengths for data packets.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	for _, p := range newSamplePackets() {
		t.Run(p.Tag().String(), func(t *testing.T) {

			t.Parallel()

			checkRoundTrip(t, "OpenPGP format", p, func(b []byte) ([]byte, error) { return Append(b, p) })

			if p.Tag() < legacyTagLimit {
				checkRoundTrip(t, "legacy format", p, func(b []byte) ([]byte, error) {
					return AppendFormat(b, p, FormatLegacy)
				})
			}

			if p.Tag().isData() {
				checkRoundTrip(t, "partial lengths", p, func(b []byte) ([]byte, error) {
					return AppendPartial(b, p, minFirstPartial)
				})
			}
		})
	}
}

// checkRoundTrip serializes p with appendFunc, parses the result, and
// compares it with p.
func checkRoundTrip(t *testing.T, how string, p Interface, appendFunc func([]byte) ([]byte, error)) {

	t.Helper()

	data, err := appendFunc(nil)
	if err != nil {
		t.Fatalf("%s: append error = %v", how, err)
	}

	got, err := Parse(data)
	if err != nil {
		t.Fatalf("%s: Parse() error = %v", how, err)
	}

	if len(got) != 1 {
		t.Fatalf("%s: Parse() returned %d packets, want 1", how, len(got))
	}

	if !reflect.DeepEqual(normalize(got[0]), normalize(p)) {
		t.Errorf("%s: Parse() = %#v, want %#v", how, got[0], p)
	}
}

// normalize clears the subpacket length encodings, which parsing records
// and hand-built packets leave at zero, so the two compare equal.
func normalize(p Interface) any {

	s, ok := p.(*Signature)
	if !ok {
		return p
	}

	c := *s
	c.Hashed = clearLengthSizes(s.Hashed)
	c.Unhashed = clearLengthSizes(s.Unhashed)

	return &c
}

// clearLengthSizes returns a copy of subs with lengthSize cleared.
func clearLengthSizes(subs []Subpacket) []Subpacket {

	if subs == nil {
		return nil
	}

	out := make([]Subpacket, len(subs))
	for i, s := range subs {
		s.lengthSize = 0
		out[i] = s
	}

	return out
}

// TestAppendPartialSplitsChunks checks the exact framing AppendPartial
// writes.
func TestAppendPartialSplitsChunks(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		bodySize  int
		chunkSize int
		want      []int
	}{
		{name: "body under one chunk gets a definite length", bodySize: 100, chunkSize: 512, want: []int{100}},
		{name: "body of exactly one chunk gets a definite length", bodySize: 512, chunkSize: 512, want: []int{512}},
		{name: "two chunks and a remainder", bodySize: 1100, chunkSize: 512, want: []int{512, 512, 76}},
		{name: "a whole number of chunks", bodySize: 2048, chunkSize: 1024, want: []int{1024, 1024}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			lit := &Literal{Format: 'b', Data: make([]byte, tc.bodySize-6)}

			data, err := AppendPartial(nil, lit, tc.chunkSize)
			if err != nil {
				t.Fatalf("AppendPartial() error = %v", err)
			}

			var parts []int

			for off := 1; off < len(data); {
				l, err := readBodyLength(data[off:])
				if err != nil {
					t.Fatalf("readBodyLength() error = %v", err)
				}

				parts = append(parts, l.n)
				off += l.size + l.n
			}

			if !reflect.DeepEqual(parts, tc.want) {
				t.Errorf("AppendPartial() parts = %v, want %v", parts, tc.want)
			}
		})
	}
}

// TestAppendFormatSized checks that the packets AppendFormat frames in
// place, Literal Data and SEIPD, get the same octets as a header followed
// by the body built apart, at every length encoding boundary and in both
// formats, after existing contents of b.
func TestAppendFormatSized(t *testing.T) {

	t.Parallel()

	type sizedCase struct {
		name   string
		p      Interface
		format Format
	}

	salt := bytes.Repeat([]byte{5}, seipdSaltSize)

	sizes := []int{0, 1, 185, 186, 191, 192, 8377, 8378, 8383, 8384, 70000}
	tests := make([]sizedCase, 0, 4*len(sizes))

	for _, n := range sizes {
		data := bytes.Repeat([]byte{'d'}, n)
		lit := &Literal{Format: 'b', FileName: []byte("f"), Data: data}
		v2 := &SEIPD{Version: 2, Cipher: CipherAES256, AEAD: AEADGCM, ChunkSize: 12, Salt: salt, Data: data}

		tests = append(tests,
			sizedCase{name: fmt.Sprintf("literal %d OpenPGP", n), p: lit, format: FormatOpenPGP},
			sizedCase{name: fmt.Sprintf("literal %d legacy", n), p: lit, format: FormatLegacy},
			sizedCase{name: fmt.Sprintf("SEIPD v1 %d", n), p: &SEIPD{Version: 1, Data: data}, format: FormatOpenPGP},
			sizedCase{name: fmt.Sprintf("SEIPD v2 %d", n), p: v2, format: FormatOpenPGP},
		)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			body, err := tc.p.AppendBody(nil)
			if err != nil {
				t.Fatal(err)
			}

			want, err := appendFormatHeader([]byte("prefix"), tc.p.Tag(), len(body), tc.format)
			if err != nil {
				t.Fatal(err)
			}

			want = append(want, body...)

			got, err := AppendFormat([]byte("prefix"), tc.p, tc.format)
			if err != nil {
				t.Fatalf("AppendFormat() error = %v", err)
			}

			if !bytes.Equal(got, want) {
				t.Errorf("AppendFormat() = %X, want %X", got, want)
			}

			if tc.format != FormatOpenPGP {
				return
			}

			head, err := AppendHeader([]byte("prefix"), tc.p.Tag(), len(body))
			if err != nil || !bytes.Equal(append(head, body...), want) {
				t.Errorf("AppendHeader() = %X, %v, want the header of %X", head, err, want)
			}
		})
	}
}

// TestAppendFormatSizedAllocs checks that framing a large Literal Data
// packet allocates its output once and does not copy the body apart.
//
//nolint:paralleltest // testutil.AllocatedBytes reads the process-wide allocation counter
func TestAppendFormatSizedAllocs(t *testing.T) {

	if testutil.RaceEnabled {
		t.Skip("the race detector changes what allocates")
	}

	lit := &Literal{Format: 'b', Data: make([]byte, 1<<20)}

	got := testutil.AllocatedBytes(5, func() {
		if _, err := Append(nil, lit); err != nil {
			t.Fatal(err)
		}
	})

	// Runtime rounding fits in the slack; a second copy would not.
	const slack = 64 << 10
	if want := uint64(len(lit.Data)) + slack; got > want {
		t.Errorf("Append() allocated %d bytes for a %d-byte literal, want at most %d", got, len(lit.Data), want)
	}
}

// TestAppendErrors checks the packets and options the append functions
// refuse.
func TestAppendErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		append  func() ([]byte, error)
		wantErr error
	}{
		{
			name:    "partial lengths on a non-data packet",
			append:  func() ([]byte, error) { return AppendPartial(nil, &UserID{ID: "x"}, 512) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "partial chunk size under 512",
			append:  func() ([]byte, error) { return AppendPartial(nil, &Literal{Format: 'b'}, 256) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "partial chunk size not a power of two",
			append:  func() ([]byte, error) { return AppendPartial(nil, &Literal{Format: 'b'}, 600) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "legacy format for a SEIPD packet",
			append:  func() ([]byte, error) { return AppendFormat(nil, &SEIPD{Version: 1}, FormatLegacy) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "public key version 5",
			append:  func() ([]byte, error) { return Append(nil, &PublicKey{Version: 5}) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "signature version 3",
			append:  func() ([]byte, error) { return Append(nil, &Signature{Version: 3}) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "v3 one-pass signature with a short key ID",
			append:  func() ([]byte, error) { return Append(nil, &OnePassSignature{Version: 3, KeyID: []byte{1}}) },
			wantErr: ErrMalformed,
		},
		{
			name:    "v3 PKESK with a short key ID",
			append:  func() ([]byte, error) { return Append(nil, &PKESK{Version: 3, KeyID: []byte{1}}) },
			wantErr: ErrMalformed,
		},
		{
			name:    "v2 SEIPD with a short salt",
			append:  func() ([]byte, error) { return Append(nil, &SEIPD{Version: 2, Salt: []byte{1}}) },
			wantErr: ErrMalformed,
		},
		{
			name:    "SEIPD version 3",
			append:  func() ([]byte, error) { return Append(nil, &SEIPD{Version: 3, Data: []byte{1}}) },
			wantErr: ErrUnsupported,
		},
		{
			name:    "literal file name over 255 octets",
			append:  func() ([]byte, error) { return Append(nil, &Literal{FileName: make([]byte, 256)}) },
			wantErr: ErrMalformed,
		},
		{
			name: "secret key with an Argon2 memory exponent too small",
			append: func() ([]byte, error) {

				return Append(nil, &SecretKey{
					Public: PublicKey{Version: 6, Algorithm: PublicKeyEd25519, Material: make([]byte, 32)},
					Usage:  S2KUsageAEAD, Cipher: CipherAES256, AEAD: AEADOCB,
					S2K: S2K{Type: S2KArgon2, Salt: make([]byte, 16), Passes: 1, Parallelism: 4, MemoryExponent: 4},
				})
			},
			wantErr: ErrMalformed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := tc.append(); !errors.Is(err, tc.wantErr) {
				t.Errorf("append error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
