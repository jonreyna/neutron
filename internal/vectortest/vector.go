package vectortest

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Vector is one vector.json.
type Vector struct {
	// ID names the vector; it matches the folder name.
	ID string `json:"id"`
	// Source says where the vector's values come from.
	Source string `json:"source"`
	// Description says what the vector checks.
	Description string `json:"description"`
	// Kind selects the test that runs the vector.
	Kind string `json:"kind"`
	// Inputs is the kind-specific inputs object.
	Inputs json.RawMessage `json:"inputs"`
	// Expected is the kind-specific expected object.
	Expected json.RawMessage `json:"expected"`
}

// Decode unpacks the vector's inputs into inputs and its expected values
// into expected, failing the test on a field the structs don't declare.
func (v *Vector) Decode(tb testing.TB, inputs, expected any) {

	tb.Helper()

	for _, part := range []struct {
		name string
		raw  json.RawMessage
		into any
	}{{"inputs", v.Inputs, inputs}, {"expected", v.Expected, expected}} {
		dec := json.NewDecoder(bytes.NewReader(part.raw))
		dec.DisallowUnknownFields()

		if err := dec.Decode(part.into); err != nil {
			tb.Fatalf("%s: decode %s: %v", v.ID, part.name, err)
		}
	}
}
