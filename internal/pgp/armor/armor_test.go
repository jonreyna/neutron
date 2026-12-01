package armor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// vector is the part of a vector.json this package reads.
type vector struct {
	// ID names the vector.
	ID string `json:"id"`
	// Kind is the vector kind.
	Kind string `json:"kind"`
	// Inputs holds the armored text.
	Inputs vectorInputs `json:"inputs"`
	// Expected holds what an armor vector decodes to.
	Expected vectorExpected `json:"expected"`
}

// vectorInputs is the inputs object of a vector.
type vectorInputs struct {
	// Armored is an armored block.
	Armored string `json:"armored"`
}

// vectorExpected is the expected object of an armor vector.
type vectorExpected struct {
	// Type is the block type.
	Type string `json:"type"`
	// DataHex is the decoded data in hex.
	DataHex string `json:"data_hex"`
	// Checksum says whether a CRC24 line is present.
	Checksum bool `json:"checksum"`
}

// vectorsDir holds the shared vector suite, relative to this package.
const vectorsDir = "../../../testdata/vectors"

// loadVectors returns every vector with an armored input.
func loadVectors(tb testing.TB) []vector {

	tb.Helper()

	paths, err := filepath.Glob(filepath.Join(vectorsDir, "*", "*", "vector.json"))
	if err != nil || len(paths) == 0 {
		tb.Fatalf("found no vectors under %s: %v", vectorsDir, err)
	}

	var vectors []vector

	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			tb.Fatal(err)
		}

		var v vector
		if err := json.Unmarshal(raw, &v); err != nil {
			tb.Fatalf("%s: %v", path, err)
		}

		if v.Inputs.Armored != "" {
			vectors = append(vectors, v)
		}
	}

	return vectors
}

// TestVectors decodes every armored vector, checks the armor vectors'
// expected data and CRC24, and checks that Encode reproduces each input
// exactly: the RFC samples and GnuPG's output both wrap at 64 characters.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range loadVectors(t) {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			b, err := Decode([]byte(v.Inputs.Armored))
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}

			if v.Kind == "armor" {
				want, decodeErr := hex.DecodeString(v.Expected.DataHex)
				if decodeErr != nil {
					t.Fatal(decodeErr)
				}

				if b.Type != v.Expected.Type || !bytes.Equal(b.Data, want) || b.Checksum != v.Expected.Checksum {
					t.Errorf("Decode() = %s, %X, checksum %t; want %s, %X, %t",
						b.Type, b.Data, b.Checksum, v.Expected.Type, want, v.Expected.Checksum)
				}
			}

			encoded, err := Encode(&b)
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}

			if string(encoded) != v.Inputs.Armored {
				t.Errorf("Encode() = %q, want the input %q", encoded, v.Inputs.Armored)
			}
		})
	}
}

// TestCRC24 checks the checksum's initial value and a value GnuPG
// computed.
func TestCRC24(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		data []byte
		want uint32
	}{
		{name: "empty input gives the initial value", data: nil, want: 0xB704CE},
		{name: "GnuPG's checksum of a text line", data: []byte("OpenPGP armor checksum vector\n"), want: 0xFA4147},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := crc24(tc.data); got != tc.want {
				t.Errorf("crc24() = %06X, want %06X", got, tc.want)
			}
		})
	}
}

// TestDecode checks headers, surrounding text, line endings and the
// decoding errors.
func TestDecode(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name        string
		text        string
		wantHeaders []Header
		wantData    string
		wantErr     error
	}{
		{
			name:        "headers, CRLF line endings and trailing spaces",
			text:        "-----BEGIN PGP MESSAGE-----  \r\nVersion: x\r\nComment: a: b\r\n\r\naGk=\r\n-----END PGP MESSAGE-----\r\n",
			wantHeaders: []Header{{Key: "Version", Value: "x"}, {Key: "Comment", Value: "a: b"}},
			wantData:    "hi",
		},
		{
			name:     "text before and after the block",
			text:     "some mail\n\n-----BEGIN PGP SIGNATURE-----\n\naGk=\n-----END PGP SIGNATURE-----\nbye\n",
			wantData: "hi",
		},
		{name: "no block", text: "hello\n", wantErr: ErrNotFound},
		{
			name:    "missing blank line after the BEGIN line",
			text:    "-----BEGIN PGP MESSAGE-----\naGk=\n-----END PGP MESSAGE-----\n",
			wantErr: ErrMalformed,
		},
		{name: "missing END line", text: "-----BEGIN PGP MESSAGE-----\n\naGk=\n", wantErr: ErrMalformed},
		{
			name:    "END line of another type",
			text:    "-----BEGIN PGP MESSAGE-----\n\naGk=\n-----END PGP SIGNATURE-----\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "bad base64",
			text:    "-----BEGIN PGP MESSAGE-----\n\naGk!\n-----END PGP MESSAGE-----\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "wrong checksum",
			text:    "-----BEGIN PGP MESSAGE-----\n\naGk=\n=AAAA\n-----END PGP MESSAGE-----\n",
			wantErr: ErrChecksumMismatch,
		},
		{
			name:    "data after the checksum line",
			text:    "-----BEGIN PGP MESSAGE-----\n\naGk=\n=AAAA\naGk=\n-----END PGP MESSAGE-----\n",
			wantErr: ErrMalformed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			b, err := Decode([]byte(tc.text))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decode() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if !reflect.DeepEqual(b.Headers, tc.wantHeaders) || string(b.Data) != tc.wantData {
				t.Errorf("Decode() = %+v, %q; want %+v, %q", b.Headers, b.Data, tc.wantHeaders, tc.wantData)
			}
		})
	}
}

// TestEncode checks line wrapping, the checksum line and the blocks
// Encode refuses.
func TestEncode(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		block   Block
		want    string
		wantErr error
	}{
		{
			// GnuPG 2.4.9 armors "hi" with the checksum line =Um4c.
			name:  "headers and a checksum",
			block: Block{Type: TypeMessage, Headers: []Header{{Key: "Comment", Value: "c"}}, Data: []byte("hi"), Checksum: true},
			want:  "-----BEGIN PGP MESSAGE-----\nComment: c\n\naGk=\n=Um4c\n-----END PGP MESSAGE-----\n",
		},
		{
			name:  "empty data",
			block: Block{Type: TypeSignature},
			want:  "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n",
		},
		{
			name:  "lines wrap at 64 characters",
			block: Block{Type: TypeMessage, Data: make([]byte, 51)},
			want: "-----BEGIN PGP MESSAGE-----\n\n" + strings.Repeat("A", 64) + "\n" + strings.Repeat("A", 4) +
				"\n-----END PGP MESSAGE-----\n",
		},
		{name: "empty type", block: Block{}, wantErr: ErrMalformed},
		{name: "type with dashes", block: Block{Type: "PGP-X"}, wantErr: ErrMalformed},
		{
			name:    "header key with a colon",
			block:   Block{Type: TypeMessage, Headers: []Header{{Key: "a:b", Value: "c"}}},
			wantErr: ErrMalformed,
		},
		{
			name:    "header value with a line break",
			block:   Block{Type: TypeMessage, Headers: []Header{{Key: "a", Value: "b\nc"}}},
			wantErr: ErrMalformed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := Encode(&tc.block)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Encode() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr == nil && string(got) != tc.want {
				t.Errorf("Encode() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDecodeCleartext checks dash-escaping, headers and the errors.
func TestDecodeCleartext(t *testing.T) {

	t.Parallel()

	const sig = "-----BEGIN PGP SIGNATURE-----\n\naGk=\n-----END PGP SIGNATURE-----\n"

	tests := []struct {
		name        string
		text        string
		wantHeaders []Header
		wantText    string
		wantErr     error
	}{
		{
			name:        "dash-escaped lines and a legacy Hash header",
			text:        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n- -a\nb  \n\n" + sig,
			wantHeaders: []Header{{Key: "Hash", Value: "SHA256"}},
			wantText:    "-a\nb  \n",
		},
		{
			name:     "the last line break before the signature isn't text",
			text:     "-----BEGIN PGP SIGNED MESSAGE-----\n\nline\r\n" + sig,
			wantText: "line",
		},
		{name: "no cleartext message", text: sig, wantErr: ErrNotFound},
		{name: "no signature", text: "-----BEGIN PGP SIGNED MESSAGE-----\n\nline\n", wantErr: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			msg, err := DecodeCleartext([]byte(tc.text))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecodeCleartext() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if !reflect.DeepEqual(msg.Headers, tc.wantHeaders) || string(msg.Text) != tc.wantText ||
				string(msg.Signature.Data) != "hi" {
				t.Errorf("DecodeCleartext() = %+v, %q, %q; want %+v, %q, \"hi\"",
					msg.Headers, msg.Text, msg.Signature.Data, tc.wantHeaders, tc.wantText)
			}
		})
	}
}

// FuzzArmor checks that Decode never panics, and that every block it
// accepts survives Encode and Decode unchanged.
func FuzzArmor(f *testing.F) {

	for _, v := range loadVectors(f) {
		f.Add([]byte(v.Inputs.Armored))
	}

	f.Add([]byte("-----BEGIN PGP MESSAGE-----\nComment: x\n\naGk=\n=Um4c\n-----END PGP MESSAGE-----\n"))

	f.Fuzz(func(t *testing.T, text []byte) {

		b, err := Decode(text)
		if err != nil {
			return
		}

		encoded, err := Encode(&b)
		if err != nil {
			return
		}

		again, err := Decode(encoded)
		if err != nil {
			t.Fatalf("Decode(Encode()) error = %v", err)
		}

		if again.Type != b.Type || !bytes.Equal(again.Data, b.Data) || again.Checksum != b.Checksum ||
			!reflect.DeepEqual(again.Headers, b.Headers) {
			t.Fatalf("round trip changed %+v into %+v", b, again)
		}
	})
}
