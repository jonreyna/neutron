package armor

// Cleartext is a cleartext signed message (RFC 9580 §7), split into its
// parts.
type Cleartext struct {
	// Headers are the armor headers after the BEGIN PGP SIGNED MESSAGE
	// line, such as the legacy "Hash: SHA256".
	Headers []Header
	// Text is the signed text with dash-escaping removed and lines joined
	// by "\n", without the line break before the signature. Lines keep
	// their trailing whitespace; the verifier strips it and turns line
	// breaks into CRLF before hashing.
	Text []byte
	// Signature is the armored signature block that follows the text.
	Signature Block
}
