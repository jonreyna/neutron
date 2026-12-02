package pgp

import (
	"fmt"
	"math"
	"time"
)

// unixTime returns t in seconds since the Unix epoch, the form OpenPGP
// stores times in, or [ErrMalformed] if t is outside what 32 bits hold.
func unixTime(t time.Time) (uint32, error) {

	seconds := t.Unix()
	if seconds < 0 || seconds > math.MaxUint32 {
		return 0, fmt.Errorf("%w: time %s outside OpenPGP's range", ErrMalformed, t.UTC())
	}

	return uint32(seconds), nil
}
