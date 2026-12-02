//go:build oracle

package packet_test

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/sqtest"
)

// dumpedPacket is one packet as a dump describes it.
type dumpedPacket struct {
	// header is the packet's first line.
	header string
	// fields maps each label to its values, in order.
	fields map[string][]string
}

// dumpHeader matches a packet's first line in Dump and sq packet dump.
var dumpHeader = regexp.MustCompile(`^\S.* Packet, (new|old) CTB`)

// TestDumpMatchesSq compares Dump with sq packet dump on every structure
// vector: the same packets, the same header lines, and the same values
// for every field both print.
func TestDumpMatchesSq(t *testing.T) {

	t.Parallel()

	t.Logf("oracle: %s", sqtest.Version(t))

	for _, v := range loadStructureVectors(t) {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			data := oracleData(t, &v)

			var ours bytes.Buffer
			if err := packet.Dump(&ours, data); err != nil {
				t.Fatalf("Dump() error = %v", err)
			}

			comparePacketDumps(t, parseDump(ours.String()), parseDump(sqtest.PacketDump(t, data)))
		})
	}
}

// oracleData returns the binary packets of a vector's input.
func oracleData(t *testing.T, v *structureVector) []byte {

	t.Helper()

	if v.Inputs.Cleartext != "" {
		msg, err := armor.DecodeCleartext([]byte(v.Inputs.Cleartext))
		if err != nil {
			t.Fatal(err)
		}

		return msg.Signature.Data
	}

	block, err := armor.Decode([]byte(v.Inputs.Armored))
	if err != nil {
		t.Fatal(err)
	}

	return block.Data
}

// comparePacketDumps checks two parsed dumps packet by packet.
func comparePacketDumps(t *testing.T, ours, sq []dumpedPacket) {

	t.Helper()

	if len(ours) != len(sq) {
		t.Fatalf("Dump() described %d packets, sq %d", len(ours), len(sq))
	}

	for i := range ours {
		if ours[i].header != sq[i].header {
			t.Errorf("packet %d: Dump() header %q, sq %q", i, ours[i].header, sq[i].header)
		}

		for _, field := range comparedFields() {
			o, okOurs := ours[i].fields[field]
			s, okSq := sq[i].fields[field]

			if !okOurs || !okSq {
				continue
			}

			if !slices.Equal(normalizeValues(o), normalizeValues(s)) {
				t.Errorf("packet %d (%s): %s = %q, sq %q", i, ours[i].header, field, o, s)
			}
		}
	}
}

// comparedFields returns the fields both dumps print with the same
// meaning. Labels only one of them prints, such as sq's "Pk size" or our
// "Secret", aren't compared.
func comparedFields() []string {

	return []string{
		"Version", "Creation time", "Pk algo", "Fingerprint", "KeyID", "Type", "Hash algo", "Digest prefix",
		"Salt", "Issuer", "Issuer Fingerprint", "Signature creation time", "Last", "Recipient",
		"Symmetric algo", "AEAD algo", "Chunk size", "Sym. algo", "S2K", "Passes", "Parallelism", "Memory",
	}
}

// parseDump splits a dump into packets and their "Label: value" lines.
// Lines before the first packet, such as sq's decryption notes, are
// skipped.
func parseDump(text string) []dumpedPacket {

	var packets []dumpedPacket

	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\n")

		if dumpHeader.MatchString(line) {
			packets = append(packets, dumpedPacket{header: line, fields: map[string][]string{}})

			continue
		}

		if len(packets) == 0 {
			continue
		}

		label, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if ok {
			p := &packets[len(packets)-1]
			p.fields[label] = append(p.fields[label], value)
		}
	}

	return packets
}

// normalizeValues maps both dumps' spellings of names onto one: sq writes
// AES-256, SHA256, SHA3_512 and EdDSA where this package writes AES256,
// SHA2-256, SHA3-512 and EdDSALegacy.
func normalizeValues(values []string) []string {

	out := make([]string, len(values))
	for i, v := range values {
		v = strings.ReplaceAll(v, "SHA2-", "SHA")
		v = strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(v))
		out[i] = strings.ReplaceAll(v, "eddsalegacy", "eddsa")
	}

	return out
}
