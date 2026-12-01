package packet

import "fmt"

// Marker is a Marker packet (RFC 9580 §5.8), which readers ignore.
type Marker struct{}

// markerBody is the only valid Marker packet body.
const markerBody = "PGP"

// parseMarker parses a Marker packet body, which must be "PGP".
func parseMarker(body []byte) (*Marker, error) {

	if string(body) != markerBody {
		return nil, fmt.Errorf("%w: marker body %q", ErrMalformed, body)
	}

	return &Marker{}, nil
}

// Tag returns [TagMarker].
func (*Marker) Tag() Tag { return TagMarker }

// AppendBody appends the packet body, "PGP", to b.
func (*Marker) AppendBody(b []byte) ([]byte, error) { return append(b, markerBody...), nil }
