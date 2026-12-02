package filter

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxNameBytes caps Drive path segments at 255 UTF-8 bytes, guaranteeing at
// most 255 UTF-16 code units across Proton Drive web and desktop clients.
const maxNameBytes = 255

// CheckName validates one file or folder name against Proton Drive's
// cross-client safety rules:
//   - rejects "", ".", and "..";
//   - rejects invalid UTF-8, '/' and '\x00';
//   - rejects names over 255 UTF-8 bytes;
//   - rejects a leading or trailing ASCII space, and a trailing '.';
//   - rejects Unicode control (Cc), format (Cf), surrogate (Cs), and space
//     separator (Zs) runes other than ASCII 0x20;
//   - allows printable punctuation including : * ? " < > | \ and all other
//     valid printable Unicode.
func CheckName(name string) error {

	if err := checkNameStructure(name); err != nil {
		return err
	}

	for _, r := range name {
		if err := checkNameRune(r); err != nil {
			return err
		}
	}

	return nil
}

// checkNameStructure validates reserved names, UTF-8 validity, byte length,
// and disallowed leading/trailing characters.
func checkNameStructure(name string) error {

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
		return fmt.Errorf("%w: leading/trailing space or trailing dot", ErrInvalidName)
	}

	return nil
}

// checkNameRune rejects structural path hazards and disallowed Unicode
// categories in one rune.
func checkNameRune(r rune) error {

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
