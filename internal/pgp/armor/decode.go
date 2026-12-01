package armor

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Armor line markers (RFC 9580 §6.2 and §7).
const (
	// beginPrefix starts an armor header line.
	beginPrefix = "-----BEGIN "
	// endPrefix starts an armor tail line.
	endPrefix = "-----END "
	// dashes ends armor header and tail lines.
	dashes = "-----"
	// signedMessage is the block type that starts a cleartext signed
	// message.
	signedMessage = "PGP SIGNED MESSAGE"
	// dashEscape starts a dash-escaped line of cleartext.
	dashEscape = "- "
	// checksumLineSize is the length of "=" plus four base64 characters.
	checksumLineSize = 5
	// lineTrailingSpace is the whitespace ignored at the end of armor
	// lines.
	lineTrailingSpace = " \t\r"
)

// ErrNotFound reports text with no armored block in it.
var ErrNotFound = errors.New("not found")

// ErrMalformed reports armor that breaks the format: a missing blank
// line or END line, bad base64, or a mismatched END line.
var ErrMalformed = errors.New("malformed")

// ErrChecksumMismatch reports a CRC24 line that doesn't match the data.
var ErrChecksumMismatch = errors.New("checksum mismatch")

// Decode decodes the first armored block in text, skipping any text
// before it and ignoring any after it. Cleartext signed messages are
// skipped; [DecodeCleartext] reads them.
func Decode(text []byte) (Block, error) {

	lines := strings.Split(string(text), "\n")

	start := findBegin(lines, func(typ string) bool { return typ != signedMessage })
	if start < 0 {
		return Block{}, fmt.Errorf("%w: no armor BEGIN line", ErrNotFound)
	}

	return decodeBlock(lines[start:])
}

// DecodeCleartext decodes the first cleartext signed message in text.
func DecodeCleartext(text []byte) (Cleartext, error) {

	lines := strings.Split(string(text), "\n")

	start := findBegin(lines, func(typ string) bool { return typ == signedMessage })
	if start < 0 {
		return Cleartext{}, fmt.Errorf("%w: no BEGIN PGP SIGNED MESSAGE line", ErrNotFound)
	}

	headers, i, err := readHeaders(lines, start+1)
	if err != nil {
		return Cleartext{}, err
	}

	end := findBegin(lines[i:], func(typ string) bool { return typ == TypeSignature })
	if end < 0 {
		return Cleartext{}, fmt.Errorf("%w: cleartext without a signature block", ErrMalformed)
	}

	body := make([]string, 0, end)
	for _, line := range lines[i : i+end] {
		body = append(body, strings.TrimPrefix(strings.TrimSuffix(line, "\r"), dashEscape))
	}

	sig, err := decodeBlock(lines[i+end:])
	if err != nil {
		return Cleartext{}, fmt.Errorf("signature: %w", err)
	}

	return Cleartext{Headers: headers, Text: []byte(strings.Join(body, "\n")), Signature: sig}, nil
}

// findBegin returns the index of the first armor header line whose block
// type match accepts, or -1.
func findBegin(lines []string, match func(typ string) bool) int {

	for i, line := range lines {
		if typ, ok := beginType(line); ok && match(typ) {
			return i
		}
	}

	return -1
}

// beginType returns the block type of an armor header line.
func beginType(line string) (string, bool) {

	line = strings.TrimRight(line, lineTrailingSpace)
	if !strings.HasPrefix(line, beginPrefix) || !strings.HasSuffix(line, dashes) ||
		len(line) <= len(beginPrefix)+len(dashes) {
		return "", false
	}

	return line[len(beginPrefix) : len(line)-len(dashes)], true
}

// decodeBlock decodes the block whose BEGIN line is lines[0].
func decodeBlock(lines []string) (Block, error) {

	typ, _ := beginType(lines[0])
	b := Block{Type: typ}

	headers, start, err := readHeaders(lines, 1)
	if err != nil {
		return Block{}, err
	}

	b.Headers = headers

	end, err := findEnd(lines, start, typ)
	if err != nil {
		return Block{}, err
	}

	body := make([]string, 0, end-start)
	for _, line := range lines[start:end] {
		body = append(body, strings.TrimRight(line, lineTrailingSpace))
	}

	// The checksum line, if any, is the last line before the END line.
	var checksum string
	if last := len(body) - 1; last >= 0 && len(body[last]) == checksumLineSize && body[last][0] == '=' {
		checksum, body, b.Checksum = body[last][1:], body[:last], true
	}

	if b.Data, err = base64.StdEncoding.DecodeString(strings.Join(body, "")); err != nil {
		return Block{}, fmt.Errorf("%w: base64: %w", ErrMalformed, err)
	}

	if b.Checksum {
		if err := checkChecksum(b.Data, checksum); err != nil {
			return Block{}, err
		}
	}

	return b, nil
}

// findEnd returns the index of the END line of a typ block whose data
// starts at lines[start].
func findEnd(lines []string, start int, typ string) (int, error) {

	for end := start; end < len(lines); end++ {
		if !strings.HasPrefix(lines[end], endPrefix) {
			continue
		}

		if tail := strings.TrimRight(lines[end], lineTrailingSpace); tail != endPrefix+typ+dashes {
			return 0, fmt.Errorf("%w: END line %q doesn't match BEGIN %s", ErrMalformed, tail, typ)
		}

		return end, nil
	}

	return 0, fmt.Errorf("%w: %s block without an END line", ErrMalformed, typ)
}

// readHeaders reads armor header lines from lines[i] up to the blank line
// that ends them, returning the headers and the index after the blank
// line.
func readHeaders(lines []string, i int) ([]Header, int, error) {

	var headers []Header

	for ; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], lineTrailingSpace)
		if line == "" {
			return headers, i + 1, nil
		}

		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, 0, fmt.Errorf("%w: armor header line %q", ErrMalformed, line)
		}

		headers = append(headers, Header{Key: key, Value: strings.TrimPrefix(value, " ")})
	}

	return nil, 0, fmt.Errorf("%w: armor headers without a blank line after them", ErrMalformed)
}

// checkChecksum compares the base64 CRC24 from a checksum line with the
// CRC24 of data.
func checkChecksum(data []byte, encoded string) error {

	const crcSize = 3

	crc, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(crc) != crcSize {
		return fmt.Errorf("%w: checksum line %q", ErrMalformed, "="+encoded)
	}

	got := uint32(crc[0])<<16 | uint32(crc[1])<<8 | uint32(crc[2])
	if want := crc24(data); got != want {
		return fmt.Errorf("%w: armor says %06X, data has %06X", ErrChecksumMismatch, got, want)
	}

	return nil
}
