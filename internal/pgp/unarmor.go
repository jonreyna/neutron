package pgp

import (
	"bytes"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/armor"
)

// armorPrefix starts every armored block this package reads.
const armorPrefix = "-----BEGIN PGP "

// unarmor returns the binary data of an armored block, or data itself if
// it isn't armored.
func unarmor(data []byte) ([]byte, error) {

	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if !bytes.HasPrefix(trimmed, []byte(armorPrefix)) {
		return data, nil
	}

	block, err := armor.Decode(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	return block.Data, nil
}
