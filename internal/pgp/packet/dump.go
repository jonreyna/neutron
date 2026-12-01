package packet

import (
	"fmt"
	"io"
)

// Dump writes a readable description of every packet in data to w, in a
// layout close to sq packet dump: a header line per packet, then its
// fields. It stops at the first packet that doesn't parse and returns
// the error after describing the packets before it.
func Dump(w io.Writer, data []byte) error {

	d := &dumpState{w: w}

	for off, i := 0, 0; off < len(data); i++ {
		f, err := readFrame(data[off:])
		if err != nil {
			return fmt.Errorf("packet %d at offset %d: %w", i, off, err)
		}

		p, err := parseBody(f.tag, f.body)
		if err != nil {
			return fmt.Errorf("packet %d at offset %d: %s: %w", i, off, f.tag, err)
		}

		if i > 0 {
			d.text(0, "")
		}

		d.header(f)
		d.packet(p)

		if d.err != nil {
			return fmt.Errorf("write dump: %w", d.err)
		}

		off += f.size
	}

	return nil
}

// dumpName returns the packet name sq packet dump prints for tag.
//
//nolint:cyclop // one case per tag
func dumpName(tag Tag) string {

	switch tag {
	case TagPKESK:
		return "Public-Key Encrypted Session Key"
	case TagSKESK:
		return "Symmetric-Key Encrypted Session Key"
	case TagSecretKey:
		return "Secret-Key"
	case TagPublicKey:
		return "Public-Key"
	case TagSecretSubkey:
		return "Secret-Subkey"
	case TagPublicSubkey:
		return "Public-Subkey"
	case TagSEIPD:
		return "Sym. Encrypted and Integrity Protected Data"
	case TagSED:
		return "Symmetrically Encrypted Data"
	case TagReserved, TagSignature, TagOnePassSignature, TagCompressed, TagMarker, TagLiteral,
		TagTrust, TagUserID, TagUserAttribute, TagPadding:
		return tag.String()
	default:
		return tag.String()
	}
}
