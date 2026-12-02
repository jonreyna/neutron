package cryptomodel

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxNameBytes caps Drive node names at 255 UTF-8 bytes, guaranteeing at
// most 255 UTF-16 code units across Proton's web and desktop clients.
const maxNameBytes = 255

// ValidateName checks name against Proton Drive's cross-client filename
// safety rules:
//   - rejects "", ".", and "..";
//   - rejects invalid UTF-8, '/' and NUL;
//   - rejects names longer than 255 UTF-8 bytes;
//   - rejects a leading or trailing ASCII space, or a trailing '.';
//   - rejects Unicode control (Cc), format (Cf), surrogate (Cs), and
//     non-ASCII space separator (Zs) runes;
//   - allows printable ASCII punctuation (including : * ? " < > | \) and
//     all other valid printable Unicode.
func ValidateName(name string) error {

	if err := validateNameStructure(name); err != nil {
		return err
	}

	for _, r := range name {
		if err := validateNameRune(r); err != nil {
			return err
		}
	}

	return nil
}

// validateNameStructure checks reserved names, byte length, UTF-8 validity,
// and leading/trailing whitespace or trailing dots.
func validateNameStructure(name string) error {

	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%w: reserved or empty name %q", ErrInvalidName, name)
	}

	if len(name) > maxNameBytes {
		return fmt.Errorf("%w: length %d exceeds %d bytes", ErrInvalidName, len(name), maxNameBytes)
	}

	if !utf8.ValidString(name) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidName)
	}

	if strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("%w: disallowed leading/trailing space or trailing dot", ErrInvalidName)
	}

	return nil
}

// validateNameRune rejects structural path and Unicode hazards in one rune.
func validateNameRune(r rune) error {

	if r == '/' || r == 0 {
		return fmt.Errorf("%w: disallowed character U+%04X", ErrInvalidName, r)
	}

	if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) {
		return fmt.Errorf("%w: disallowed control/format rune U+%04X", ErrInvalidName, r)
	}

	if r != ' ' && unicode.Is(unicode.Zs, r) {
		return fmt.Errorf("%w: disallowed space separator U+%04X", ErrInvalidName, r)
	}

	return nil
}
