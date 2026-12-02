package pgp

import "bytes"

// maxCanonicalPrealloc bounds upfront preallocation in [canonicalText] so
// adding the newline count to len(data) can never overflow int.
const maxCanonicalPrealloc = 64 << 20

// canonicalText returns data with every line ending as CR LF, the form
// a text signature hashes (RFC 9580 §5.2.1.2). A CR LF stays as it is.
func canonicalText(data []byte) []byte {

	newlines := bytes.Count(data, []byte("\n"))
	capHint := len(data)
	if capHint <= maxCanonicalPrealloc && newlines <= maxCanonicalPrealloc {
		capHint += newlines
	}

	out := make([]byte, 0, capHint)

	for i, b := range data {
		if b == '\n' && (i == 0 || data[i-1] != '\r') {
			out = append(out, '\r')
		}

		out = append(out, b)
	}

	return out
}

// cleartextSigned returns the text of a cleartext signed message without
// the trailing spaces and tabs of each line, which RFC 9580 §7.2 leaves
// out of the signature. [canonicalText] then turns its line endings into
// CR LF.
func cleartextSigned(text []byte) []byte {

	lines := bytes.Split(text, []byte("\n"))
	for i, line := range lines {
		lines[i] = bytes.TrimRight(line, " \t\r")
	}

	return bytes.Join(lines, []byte("\n"))
}
