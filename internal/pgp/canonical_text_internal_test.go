package pgp

import "testing"

// TestCanonicalText checks the line ending conversion text signatures
// hash, and the whitespace cleartext signatures leave out.
func TestCanonicalText(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name          string
		in            string
		wantCanonical string
		wantCleartext string
	}{
		{name: "empty", in: "", wantCanonical: "", wantCleartext: ""},
		{name: "LF becomes CR LF", in: "a\nb\n", wantCanonical: "a\r\nb\r\n", wantCleartext: "a\nb\n"},
		{name: "CR LF stays", in: "a\r\nb", wantCanonical: "a\r\nb", wantCleartext: "a\nb"},
		{name: "a leading LF", in: "\na", wantCanonical: "\r\na", wantCleartext: "\na"},
		{name: "trailing spaces and tabs", in: "a \t\nb  ", wantCanonical: "a \t\r\nb  ", wantCleartext: "a\nb"},
		{name: "inner spaces stay", in: "a b\n", wantCanonical: "a b\r\n", wantCleartext: "a b\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := string(canonicalText([]byte(tc.in))); got != tc.wantCanonical {
				t.Errorf("canonicalText(%q) = %q, want %q", tc.in, got, tc.wantCanonical)
			}

			if got := string(cleartextSigned([]byte(tc.in))); got != tc.wantCleartext {
				t.Errorf("cleartextSigned(%q) = %q, want %q", tc.in, got, tc.wantCleartext)
			}
		})
	}
}
