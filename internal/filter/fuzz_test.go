package filter_test

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/jonreyna/neutron/internal/filter"
)

// FuzzCheckName fuzzes Proton Drive filename validation and asserts every
// structural and Unicode safety invariant on accepted names.
func FuzzCheckName(f *testing.F) {

	seeds := []string{
		"",
		".",
		"..",
		"readme.md",
		" leading",
		"trailing ",
		"trailing.",
		strings.Repeat("a", 255),
		strings.Repeat("a", 256),
		"a/b",
		"a\x00b",
		"bad\xffutf8",
		"safe\u202etxt.exe",
		"zero\u200bwidth",
		"\ufeffbom",
		"nbsp\u00a0name",
		`ok:a*b?c"d<e>f|g\h`,
		"café_🚀.txt",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, name string) {
		err := filter.CheckName(name)
		if err != nil {
			return
		}

		assertValidNameInvariants(t, name)
	})
}

// assertValidNameInvariants checks every invariant guaranteed when
// filter.CheckName returns nil.
func assertValidNameInvariants(t *testing.T, name string) {

	t.Helper()

	if name == "" || name == "." || name == ".." {
		t.Fatalf("accepted reserved name %q", name)
	}

	if len(name) > 255 || !utf8.ValidString(name) {
		t.Fatalf("accepted invalid length/UTF-8 name %q", name)
	}

	if strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		t.Fatalf("accepted edge space/dot name %q", name)
	}

	for _, r := range name {
		if r == '/' || r == 0 || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) {
			t.Fatalf("accepted disallowed rune U+%04X in %q", r, name)
		}

		if r != ' ' && unicode.Is(unicode.Zs, r) {
			t.Fatalf("accepted non-ASCII space U+%04X in %q", r, name)
		}
	}
}
