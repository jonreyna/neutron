package bcrypt

import "fmt"

// setting is a parsed bcrypt prefix: version, cost and 16-byte salt.
type setting struct {
	// minor is the minor version character ('a', 'b' or 'y').
	minor byte
	// cost is the base-2 logarithm of the Eksblowfish iteration count.
	cost int
	// encodedSalt is the original 22-character bcrypt base64 salt.
	encodedSalt string
	// salt is the decoded 16-byte raw salt.
	salt [SaltSize]byte
}

// Setting layout offsets and sizes for "$2<minor>$<dd>$<22-char-salt>".
const (
	// settingMinSize is the length of "$2y$10$" plus the 22-char salt.
	settingMinSize = 29
	// minorIndex is the offset of the minor version byte ('a', 'b' or 'y').
	minorIndex = 2
	// costTensIndex is the offset of the tens digit of the cost.
	costTensIndex = 4
	// costOnesIndex is the offset of the ones digit of the cost.
	costOnesIndex = 5
	// costSepIndex is the offset of the '$' after the two cost digits.
	costSepIndex = 6
	// saltStartIndex is the offset where the 22-character encoded salt starts.
	saltStartIndex = 7
	// decimalBase multiplies the tens digit when parsing the two-digit cost.
	decimalBase = 10
)

// parseSetting validates and parses a bcrypt setting: either a 29-byte
// prefix ("$2<minor>$<cost>$<22-char-salt>") or a full 60-byte hash.
func parseSetting(raw []byte) (setting, error) {

	if len(raw) != settingMinSize && len(raw) != HashSize {
		return setting{}, fmt.Errorf("%w: bcrypt setting of %d bytes", ErrMalformed, len(raw))
	}

	minor, cost, err := parsePrefix(raw)
	if err != nil {
		return setting{}, err
	}

	encodedSalt := string(raw[saltStartIndex:settingMinSize])

	decoded, err := DecodeBase64(encodedSalt)
	if err != nil {
		return setting{}, fmt.Errorf("%w: bcrypt salt: %w", ErrMalformed, err)
	}

	if len(decoded) != SaltSize {
		return setting{}, fmt.Errorf("%w: bcrypt salt of %d bytes", ErrMalformed, len(decoded))
	}

	out := setting{
		minor:       minor,
		cost:        cost,
		encodedSalt: encodedSalt,
	}
	copy(out.salt[:], decoded)

	return out, nil
}

// parsePrefix validates "$2<minor>$<dd>$" and returns the minor version
// byte and integer cost.
func parsePrefix(raw []byte) (byte, int, error) {

	if raw[0] != '$' || raw[1] != '2' || raw[3] != '$' || raw[costSepIndex] != '$' {
		return 0, 0, fmt.Errorf("%w: bcrypt setting prefix", ErrMalformed)
	}

	minor := raw[minorIndex]
	if minor != 'a' && minor != 'b' && minor != 'y' {
		return 0, 0, fmt.Errorf("%w: bcrypt version $2%c$", ErrUnsupported, minor)
	}

	cost, err := parseCost(raw[costTensIndex], raw[costOnesIndex])
	if err != nil {
		return 0, 0, err
	}

	return minor, cost, nil
}

// parseCost parses two ASCII digits as a bcrypt cost in [MinCost, MaxCost].
func parseCost(tens, ones byte) (int, error) {

	if tens < '0' || tens > '9' || ones < '0' || ones > '9' {
		return 0, fmt.Errorf("%w: non-digit bcrypt cost", ErrMalformed)
	}

	cost := int(tens-'0')*decimalBase + int(ones-'0')
	if cost < MinCost || cost > MaxCost {
		return 0, fmt.Errorf("%w: %d outside [%d, %d]", ErrInvalidCost, cost, MinCost, MaxCost)
	}

	return cost, nil
}
