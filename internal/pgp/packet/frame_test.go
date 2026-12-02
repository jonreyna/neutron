package packet

import (
	"bytes"
	"errors"
	"testing"
)

// TestReadFrame checks header framing in both formats, Partial Body
// Lengths, and the framing errors.
func TestReadFrame(t *testing.T) {

	t.Parallel()

	body600 := bytes.Repeat([]byte{0xAB}, 600)

	tests := []struct {
		name        string
		data        []byte
		wantTag     Tag
		wantFormat  Format
		wantBody    []byte
		wantSize    int
		wantPartial bool
		wantErr     error
	}{
		{
			name: "OpenPGP 1-octet length", data: []byte{0xCD, 0x03, 'a', 'b', 'c', 0xFF},
			wantTag: TagUserID, wantFormat: FormatOpenPGP, wantBody: []byte("abc"), wantSize: 5,
		},
		{
			name: "OpenPGP 2-octet length", data: append([]byte{0xCB, 0xC1, 0x98}, body600...),
			wantTag: TagLiteral, wantFormat: FormatOpenPGP, wantBody: body600, wantSize: 603,
		},
		{
			name: "OpenPGP 5-octet length", data: append([]byte{0xCB, 0xFF, 0, 0, 0x02, 0x58}, body600...),
			wantTag: TagLiteral, wantFormat: FormatOpenPGP, wantBody: body600, wantSize: 606,
		},
		{
			name:    "partial lengths are joined",
			data:    append(append(append([]byte{0xCB, 0xE9}, body600[:512]...), 0x58), body600[512:]...),
			wantTag: TagLiteral, wantFormat: FormatOpenPGP, wantBody: body600, wantSize: 603, wantPartial: true,
		},
		{
			name:    "partial lengths may end with a zero length",
			data:    append(append([]byte{0xCB, 0xE9}, body600[:512]...), 0x00),
			wantTag: TagLiteral, wantFormat: FormatOpenPGP, wantBody: body600[:512], wantSize: 515, wantPartial: true,
		},
		{
			name: "legacy 1-octet length", data: []byte{0xB4, 0x02, 'h', 'i'},
			wantTag: TagUserID, wantFormat: FormatLegacy, wantBody: []byte("hi"), wantSize: 4,
		},
		{
			name: "legacy 2-octet length", data: append([]byte{0xAD, 0x02, 0x58}, body600...),
			wantTag: TagLiteral, wantFormat: FormatLegacy, wantBody: body600, wantSize: 603,
		},
		{
			name: "legacy 4-octet length", data: []byte{0xB6, 0, 0, 0, 0x02, 'h', 'i'},
			wantTag: TagUserID, wantFormat: FormatLegacy, wantBody: []byte("hi"), wantSize: 7,
		},
		{
			name: "legacy indeterminate length runs to the end", data: []byte{0xAF, 'x', 'y', 'z'},
			wantTag: TagLiteral, wantFormat: FormatLegacy, wantBody: []byte("xyz"), wantSize: 4,
		},
		{name: "empty input", data: nil, wantErr: ErrMalformed},
		{name: "first octet lacks bit 7", data: []byte{0x4D, 0x00}, wantErr: ErrMalformed},
		{name: "reserved tag 0", data: []byte{0xC0, 0x00}, wantErr: ErrMalformed},
		{name: "body runs past the data", data: []byte{0xCD, 0x05, 'a'}, wantErr: ErrMalformed},
		{name: "missing length", data: []byte{0xCD}, wantErr: ErrMalformed},
		{name: "truncated 2-octet length", data: []byte{0xCD, 0xC1}, wantErr: ErrMalformed},
		{name: "truncated 5-octet length", data: []byte{0xCD, 0xFF, 0, 0}, wantErr: ErrMalformed},
		{
			name: "partial length on a non-data packet", data: append([]byte{0xCD, 0xE9}, body600[:513]...),
			wantErr: ErrMalformed,
		},
		{
			name: "first partial length under 512", data: append([]byte{0xCB, 0xE8}, body600[:257]...),
			wantErr: ErrMalformed,
		},
		{
			name: "partial body ends without a final length", data: append([]byte{0xCB, 0xE9}, body600[:512]...),
			wantErr: ErrMalformed,
		},
		{name: "legacy indeterminate length on a non-data packet", data: []byte{0xB7, 'h'}, wantErr: ErrMalformed},
		{name: "truncated legacy length", data: []byte{0xB5, 0x00}, wantErr: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			f, err := readFrame(tc.data)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("readFrame() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if f.tag != tc.wantTag || f.format != tc.wantFormat || f.size != tc.wantSize || f.partial != tc.wantPartial {
				t.Errorf("readFrame() = tag %s, format %s, size %d, partial %t; want %s, %s, %d, %t",
					f.tag, f.format, f.size, f.partial, tc.wantTag, tc.wantFormat, tc.wantSize, tc.wantPartial)
			}

			if !bytes.Equal(f.body, tc.wantBody) {
				t.Errorf("readFrame() body = %x, want %x", f.body, tc.wantBody)
			}
		})
	}
}

// TestBodyLengthRoundTrip checks that appendBodyLength writes the
// shortest encoding and readBodyLength reads it back, at every boundary.
func TestBodyLengthRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		n        uint32
		wantSize int
	}{
		{name: "zero", n: 0, wantSize: 1},
		{name: "largest 1-octet length", n: 191, wantSize: 1},
		{name: "smallest 2-octet length", n: 192, wantSize: 2},
		{name: "largest 2-octet length", n: 8383, wantSize: 2},
		{name: "smallest 5-octet length", n: 8384, wantSize: 5},
		{name: "largest length", n: 1<<32 - 1, wantSize: 5},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			encoded := appendBodyLength(nil, tc.n)
			if len(encoded) != tc.wantSize {
				t.Errorf("appendBodyLength(%d) = %x, want %d octets", tc.n, encoded, tc.wantSize)
			}

			l, err := readBodyLength(encoded)
			if err != nil {
				t.Fatalf("readBodyLength(%x) error = %v", encoded, err)
			}

			if l.n != int(tc.n) || l.size != tc.wantSize || l.partial {
				t.Errorf("readBodyLength(%x) = %+v, want n %d, size %d", encoded, l, tc.n, tc.wantSize)
			}
		})
	}
}

// TestAppendHeaderErrors checks the headers appendFormatHeader refuses.
func TestAppendHeaderErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		tag    Tag
		n      int
		format Format
	}{
		{name: "legacy format with tag 16 or above", tag: TagSEIPD, n: 1, format: FormatLegacy},
		{name: "tag above 63", tag: 64, n: 1, format: FormatOpenPGP},
		{name: "negative length", tag: TagUserID, n: -1, format: FormatOpenPGP},
		{name: "unknown format", tag: TagUserID, n: 1, format: 9},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := appendFormatHeader(nil, tc.tag, tc.n, tc.format); !errors.Is(err, ErrUnsupported) {
				t.Errorf("appendFormatHeader() error = %v, want %v", err, ErrUnsupported)
			}
		})
	}
}
