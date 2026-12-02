package cryptomodel

// xattrCommon is the wire JSON Common object inside Proton Drive XAttr.
type xattrCommon struct {
	// ModificationTime is the UTC ISO 8601 timestamp
	// ("2006-01-02T15:04:05.000Z").
	ModificationTime string `json:"ModificationTime,omitempty"` //nolint:tagliatelle // Proton XAttr uses PascalCase
	// Size is the plaintext file size in bytes.
	Size *int64 `json:"Size,omitempty"` //nolint:tagliatelle // Proton XAttr wire format uses PascalCase
	// BlockSizes lists the plaintext size of each uploaded block in order.
	// A non-nil pointer to an empty slice encodes as [] for empty files.
	BlockSizes *[]int64 `json:"BlockSizes,omitempty"` //nolint:tagliatelle // Proton XAttr wire format uses PascalCase
	// Digests holds file content hashes such as SHA1.
	Digests *xattrDigests `json:"Digests,omitempty"` //nolint:tagliatelle // Proton XAttr wire format uses PascalCase
}
