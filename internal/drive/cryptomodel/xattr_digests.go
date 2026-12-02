package cryptomodel

// xattrDigests is the wire JSON Digests object inside Proton Drive XAttr.
type xattrDigests struct {
	// SHA1 is the lowercase hex SHA-1 digest of the file's plaintext.
	SHA1 string `json:"SHA1,omitempty"` //nolint:tagliatelle // Proton XAttr wire format uses uppercase SHA1
}
