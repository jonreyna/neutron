package packet

import "fmt"

// S2KType is a String-to-Key Specifier Type ID (RFC 9580 §3.7.1).
type S2KType uint8

// The S2KType values this package knows.
const (
	// S2KSimple hashes the passphrase alone (read-only).
	S2KSimple S2KType = 0
	// S2KSalted hashes a salt and the passphrase.
	S2KSalted S2KType = 1
	// S2KIteratedSalted hashes the salt and passphrase repeatedly.
	S2KIteratedSalted S2KType = 3
	// S2KArgon2 is Argon2id.
	S2KArgon2 S2KType = 4
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (s S2KType) String() string {

	switch s {
	case S2KSimple:
		return "Simple"
	case S2KSalted:
		return "Salted"
	case S2KIteratedSalted:
		return "Iterated and Salted"
	case S2KArgon2:
		return "Argon2"
	default:
		return fmt.Sprintf("S2KType(%d)", uint8(s))
	}
}
