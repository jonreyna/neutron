package packet

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// dumpState writes Dump's lines. The first write error sticks, and later
// writes do nothing.
type dumpState struct {
	// w receives the output.
	w io.Writer
	// err is the first write error, or nil.
	err error
}

// Dump layout, matching sq packet dump.
const (
	// dumpTimeLayout is how Dump prints times.
	dumpTimeLayout = "2006-01-02 15:04:05 UTC"
	// fieldIndent indents a packet's fields.
	fieldIndent = 4
	// secretIndent indents a secret key's protection fields.
	secretIndent = 8
	// nestedStep indents nested fields further.
	nestedStep = 2
)

// line writes "key: value" at the given indent, in spaces.
func (d *dumpState) line(indent int, key string, value any) {

	if d.err != nil {
		return
	}

	_, d.err = fmt.Fprintf(d.w, "%s%s: %v\n", strings.Repeat(" ", indent), key, value)
}

// text writes s on a line of its own at the given indent.
func (d *dumpState) text(indent int, s string) {

	if d.err != nil {
		return
	}

	_, d.err = fmt.Fprintf(d.w, "%s%s\n", strings.Repeat(" ", indent), s)
}

// time writes a time field given in seconds since the Unix epoch.
func (d *dumpState) time(indent int, key string, seconds uint32) {
	d.line(indent, key, time.Unix(int64(seconds), 0).UTC().Format(dumpTimeLayout))
}

// hex writes a field as uppercase hexadecimal.
func (d *dumpState) hex(indent int, key string, b []byte) { d.line(indent, key, fmt.Sprintf("%X", b)) }

// size writes a field's length in octets.
func (d *dumpState) size(indent int, key string, b []byte) {
	d.line(indent, key, fmt.Sprintf("%d bytes", len(b)))
}

// header writes a packet's first line, as sq packet dump does.
func (d *dumpState) header(f frame) {

	ctb := "new"
	if f.format == FormatLegacy {
		ctb = "old"
	}

	partial := ""
	if f.partial {
		partial = ", partial length"
	}

	d.text(0, fmt.Sprintf("%s Packet, %s CTB%s, %d bytes", dumpName(f.tag), ctb, partial, len(f.body)))
}

// packet writes the fields of p.
//
//nolint:cyclop,gocyclo // one case per packet type
func (d *dumpState) packet(p Interface) {

	const indent = fieldIndent

	switch p := p.(type) {
	case *PublicKey:
		d.publicKey(p)
	case *SecretKey:
		d.secretKey(p)
	case *Signature:
		d.signature(indent, p)
	case *OnePassSignature:
		d.onePassSignature(p)
	case *PKESK:
		d.pkesk(p)
	case *SEIPD:
		d.seipd(p)
	case *Compressed:
		d.line(indent, "Algorithm", p.Algorithm)
		d.size(indent, "Data", p.Data)
	case *Literal:
		d.line(indent, "Format", fmt.Sprintf("%q", p.Format))
		d.line(indent, "Filename", fmt.Sprintf("%q", p.FileName))
		d.time(indent, "Date", p.Date)
		d.size(indent, "Content", p.Data)
	case *UserID:
		d.line(indent, "Value", fmt.Sprintf("%q", p.ID))
	case *Marker:
	case *Padding:
		d.size(indent, "Padding", p.Data)
	case *Opaque:
		d.size(indent, "Body", p.Body)
	default:
		d.line(indent, "Unknown packet type", fmt.Sprintf("%T", p))
	}
}

// publicKey writes a public key's fields.
func (d *dumpState) publicKey(k *PublicKey) {

	const indent = fieldIndent

	d.line(indent, "Version", k.Version)
	d.time(indent, "Creation time", k.Created)
	d.line(indent, "Pk algo", k.Algorithm)

	if m, _, err := ParseKeyMaterial(k.Algorithm, k.Material); err == nil && m.OID != nil {
		d.hex(indent, "Curve OID", m.OID)
	}

	fp, err := k.Fingerprint()
	if err != nil {
		d.line(indent, "Fingerprint", err)

		return
	}

	d.hex(indent, "Fingerprint", fp)

	id, err := k.KeyID()
	if err != nil {
		d.line(indent, "KeyID", err)

		return
	}

	d.hex(indent, "KeyID", id)
}

// secretKey writes a secret key's fields.
func (d *dumpState) secretKey(k *SecretKey) {

	const indent = secretIndent

	d.publicKey(&k.Public)
	d.text(fieldIndent, "Secret Key:")
	d.line(indent, "S2K usage", k.Usage)

	if k.Usage != S2KUsageNone {
		d.line(indent, "Sym. algo", k.Cipher)

		if k.Usage == S2KUsageAEAD {
			d.line(indent, "AEAD algo", k.AEAD)
		}

		d.s2k(indent, &k.S2K)
		d.hex(indent, "IV", k.IV)
	}

	d.size(indent, "Secret", k.Secret)
}

// s2k writes an S2K Specifier's fields.
func (d *dumpState) s2k(indent int, s *S2K) {

	d.line(indent, "S2K", s.Type)

	switch s.Type {
	case S2KSimple:
		d.line(indent+nestedStep, "Hash", s.Hash)
	case S2KSalted:
		d.line(indent+nestedStep, "Hash", s.Hash)
		d.hex(indent+nestedStep, "Salt", s.Salt)
	case S2KIteratedSalted:
		d.line(indent+nestedStep, "Hash", s.Hash)
		d.hex(indent+nestedStep, "Salt", s.Salt)
		d.line(indent+nestedStep, "Count", fmt.Sprintf("%d (%d octets)", s.Count, s.OctetCount()))
	case S2KArgon2:
		d.hex(indent+nestedStep, "Salt", s.Salt)
		d.line(indent+nestedStep, "Passes", s.Passes)
		d.line(indent+nestedStep, "Parallelism", s.Parallelism)
		d.line(indent+nestedStep, "Memory", fmt.Sprintf("%d (%d KiB)", s.MemoryExponent, uint64(1)<<s.MemoryExponent))
	default:
	}
}

// signature writes a signature's fields at indent.
func (d *dumpState) signature(indent int, s *Signature) {

	d.line(indent, "Version", s.Version)
	d.line(indent, "Type", s.Type)
	d.line(indent, "Pk algo", s.Algorithm)
	d.line(indent, "Hash algo", s.Hash)

	if len(s.Hashed) > 0 {
		d.text(indent, "Hashed area:")
		d.subpackets(indent+nestedStep, s.Hashed)
	}

	if len(s.Unhashed) > 0 {
		d.text(indent, "Unhashed area:")
		d.subpackets(indent+nestedStep, s.Unhashed)
	}

	d.hex(indent, "Digest prefix", s.HashPrefix[:])

	if s.Salt != nil {
		d.hex(indent, "Salt", s.Salt)
	}

	d.size(indent, "Signature", s.Material)
}

// subpackets writes one line per subpacket.
func (d *dumpState) subpackets(indent int, subs []Subpacket) {

	for i := range subs {
		s := &subs[i]

		critical := ""
		if s.Critical {
			critical = " (critical)"
		}

		d.text(indent, subpacketText(s)+critical)

		if s.Type == SubpacketEmbeddedSignature {
			if sig, err := parseSignature(s.Data); err == nil {
				d.signature(indent+nestedStep, sig)
			}
		}
	}
}

// onePassSignature writes a one-pass signature's fields.
func (d *dumpState) onePassSignature(o *OnePassSignature) {

	const indent = fieldIndent

	d.line(indent, "Version", o.Version)
	d.line(indent, "Type", o.Type)
	d.line(indent, "Pk algo", o.Algorithm)
	d.line(indent, "Hash algo", o.Hash)

	if o.Version == version3 {
		d.hex(indent, "Issuer", o.KeyID)
	} else {
		d.hex(indent, "Issuer", o.Fingerprint)
		d.hex(indent, "Salt", o.Salt)
	}

	d.line(indent, "Last", o.Nested != 0)
}

// pkesk writes a PKESK packet's fields.
func (d *dumpState) pkesk(p *PKESK) {

	const indent = fieldIndent

	d.line(indent, "Version", p.Version)

	switch {
	case p.Version == version3:
		d.hex(indent, "Recipient", p.KeyID)
	case len(p.Fingerprint) > 0:
		d.hex(indent, "Recipient", p.Fingerprint)
	default:
		d.line(indent, "Recipient", "anonymous")
	}

	d.line(indent, "Pk algo", p.Algorithm)
	d.size(indent, "Fields", p.Fields)
}

// seipd writes a SEIPD packet's fields.
func (d *dumpState) seipd(s *SEIPD) {

	const (
		indent         = fieldIndent
		chunkSizeShift = 6
	)

	d.line(indent, "Version", s.Version)

	if s.Version == version2 {
		d.line(indent, "Symmetric algo", s.Cipher)
		d.line(indent, "AEAD algo", s.AEAD)
		d.line(indent, "Chunk size", uint64(1)<<(s.ChunkSize+chunkSizeShift))
		d.hex(indent, "Salt", s.Salt)
	}

	d.size(indent, "Data", s.Data)
}
