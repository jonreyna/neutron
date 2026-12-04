package dbus_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestSignatureTypes checks that Types splits valid signatures into their
// complete types and refuses invalid ones, including those over the
// specification's length and nesting limits.
func TestSignatureTypes(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		sig  dbus.Signature
		want []string
		ok   bool
	}{
		{name: "empty", sig: "", want: nil, ok: true},
		{name: "one basic type", sig: "s", want: []string{"s"}, ok: true},
		{name: "several types", sig: "a{sv}asu", want: []string{"a{sv}", "as", "u"}, ok: true},
		{name: "secret struct", sig: "(oayays)", want: []string{"(oayays)"}, ok: true},
		{name: "dictionary of structs", sig: "a{o(oayays)}", want: []string{"a{o(oayays)}"}, ok: true},
		{name: "arrays at the depth limit", sig: dbus.Signature(strings.Repeat("a", 32) + "y"), want: []string{strings.Repeat("a", 32) + "y"}, ok: true},
		{name: "arrays over the depth limit", sig: dbus.Signature(strings.Repeat("a", 33) + "y")},
		{name: "structs over the depth limit", sig: dbus.Signature(strings.Repeat("(", 33) + "y" + strings.Repeat(")", 33))},
		{name: "over the length limit", sig: dbus.Signature(strings.Repeat("y", 256))},
		{name: "array without an element type", sig: "a"},
		{name: "unclosed struct", sig: "(s"},
		{name: "empty struct", sig: "()"},
		{name: "dictionary entry outside an array", sig: "{sv}"},
		{name: "dictionary key that isn't basic", sig: "a{vs}"},
		{name: "dictionary entry without a value", sig: "a{s}"},
		{name: "dictionary entry with two values", sig: "a{sss}"},
		{name: "unix file descriptor", sig: "h"},
		{name: "unknown type code", sig: "z"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := tc.sig.Types()
			if !tc.ok {
				if !errors.Is(err, dbus.ErrBadSignature) {
					t.Fatalf("Types(%q) error = %v, want ErrBadSignature", tc.sig, err)
				}

				return
			}

			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("Types(%q) = %q, %v, want %q", tc.sig, got, err, tc.want)
			}
		})
	}
}
