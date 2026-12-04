package dbus

// Variant is a value of type v: a value carried together with its own
// signature.
type Variant struct {
	// Signature is the single complete type of Value.
	Signature Signature
	// Value is the value, as the Go type its signature calls for (see the
	// package documentation).
	Value any
}

// MakeVariant returns a variant holding value as the type sig names.
func MakeVariant(sig Signature, value any) Variant { return Variant{Signature: sig, Value: value} }
