package cryptomodel

// xattrDocument is the top-level Proton Drive XAttr wire JSON envelope.
type xattrDocument struct {
	// Common holds the standard Proton Drive file and folder attributes.
	Common *xattrCommon `json:"Common,omitempty"` //nolint:tagliatelle // Proton XAttr wire format uses PascalCase
}
