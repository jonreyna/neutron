package packet

import (
	"errors"
	"fmt"
)

// Packet versions this package parses.
const (
	// version1 is SEIPD v1.
	version1 = 1
	// version2 is SEIPD v2.
	version2 = 2
	// version3 is PKESK v3 and One-Pass Signature v3.
	version3 = 3
	// version4 is v4 keys and signatures.
	version4 = 4
	// version6 is v6 keys, signatures, PKESK and One-Pass Signature.
	version6 = 6
)

// ErrMalformed reports data that breaks the packet format: a truncated
// field, a length that runs past its packet, or a reserved value.
var ErrMalformed = errors.New("malformed")

// ErrUnsupported reports valid data outside the subset this package
// implements, such as a v5 key or a legacy S2K usage octet.
var ErrUnsupported = errors.New("unsupported")

// Parse parses every packet in data, in order. It doesn't descend into
// container packets: a compressed or encrypted packet's contents stay
// opaque until a caller decompresses or decrypts them and parses the
// result.
//
// Parsed packets alias data, except for bodies joined from Partial Body
// Lengths. Don't modify data while the packets are in use.
func Parse(data []byte) ([]Interface, error) {

	var packets []Interface

	for off := 0; off < len(data); {
		p, n, err := ParseFirst(data[off:])
		if err != nil {
			return nil, fmt.Errorf("packet %d at offset %d: %w", len(packets), off, err)
		}

		packets = append(packets, p)
		off += n
	}

	return packets, nil
}

// ParseFirst parses the packet at the start of data and returns it with
// the number of octets it took.
//
//nolint:ireturn // a packet stream holds many types; callers switch on them
func ParseFirst(data []byte) (Interface, int, error) {

	f, err := readFrame(data)
	if err != nil {
		return nil, 0, err
	}

	p, err := parseBody(f.tag, f.body)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", f.tag, err)
	}

	return p, f.size, nil
}

// parseBody parses a packet body by its tag. Tags outside this package's
// scope become [Opaque] packets.
//
//nolint:cyclop,gocyclo,ireturn // one case per packet tag reads better than a lookup table
func parseBody(tag Tag, body []byte) (Interface, error) {

	switch tag {
	case TagPKESK:
		return boxed(parsePKESK(body))
	case TagSignature:
		return boxed(parseSignature(body))
	case TagOnePassSignature:
		return boxed(parseOnePassSignature(body))
	case TagSecretKey, TagSecretSubkey:
		return boxed(parseSecretKey(body, tag == TagSecretSubkey))
	case TagPublicKey, TagPublicSubkey:
		return boxed(parsePublicKey(body, tag == TagPublicSubkey))
	case TagCompressed:
		return boxed(parseCompressed(body))
	case TagMarker:
		return boxed(parseMarker(body))
	case TagLiteral:
		return boxed(parseLiteral(body))
	case TagUserID:
		return &UserID{ID: string(body)}, nil
	case TagSEIPD:
		return boxed(parseSEIPD(body))
	case TagPadding:
		return &Padding{Data: body}, nil
	case TagSKESK, TagSED, TagTrust, TagUserAttribute:
		return &Opaque{PacketTag: tag, Body: body}, nil
	case TagReserved:
		return nil, fmt.Errorf("%w: reserved packet tag 0", ErrMalformed)
	default:
		return &Opaque{PacketTag: tag, Body: body}, nil
	}
}

// boxed converts a typed parse result to an [Interface], keeping a nil
// pointer from becoming a non-nil interface on error.
//
//nolint:ireturn // it exists to return the interface
func boxed[T Interface](p T, err error) (Interface, error) {

	if err != nil {
		return nil, err
	}

	return p, nil
}
