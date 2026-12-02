package packet_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// structureVector is a vector of kind "structure" (see
// testdata/vectors/README.md).
type structureVector struct {
	// ID names the vector.
	ID string `json:"id"`
	// Kind is the vector kind.
	Kind string `json:"kind"`
	// Inputs holds the armored data or cleartext message.
	Inputs structureInputs `json:"inputs"`
	// Expected holds the facts the source states.
	Expected structureExpected `json:"expected"`
}

// structureInputs is the inputs object of a structure vector.
type structureInputs struct {
	// Armored is an armored block.
	Armored string `json:"armored"`
	// Cleartext is a cleartext signed message.
	Cleartext string `json:"cleartext"`
	// BinaryHex is the source's hex dump of the same packets, when given.
	BinaryHex string `json:"binary_hex"`
}

// structureExpected is the expected object of a structure vector.
type structureExpected struct {
	// Text is a cleartext message's text.
	Text *string `json:"text"`
	// Packets holds one map of facts per packet.
	Packets []map[string]any `json:"packets"`
}

// vectorsDir holds the shared vector suite, relative to this package.
const vectorsDir = "../../../testdata/vectors"

// TestVectorsStructure parses every structure vector, checks each fact
// it states, and checks that every packet serializes back to its exact
// original octets.
func TestVectorsStructure(t *testing.T) {

	t.Parallel()

	vectors := loadStructureVectors(t)
	if len(vectors) == 0 {
		t.Fatal("found no structure vectors")
	}

	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			data := vectorData(t, &v)
			checkPackets(t, data, v.Expected.Packets)
		})
	}
}

// loadStructureVectors reads every structure vector.
func loadStructureVectors(tb testing.TB) []structureVector {

	tb.Helper()

	paths, err := filepath.Glob(filepath.Join(vectorsDir, "*", "*", "vector.json"))
	if err != nil || len(paths) == 0 {
		tb.Fatalf("found no vectors under %s: %v", vectorsDir, err)
	}

	var vectors []structureVector

	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			tb.Fatal(err)
		}

		var v structureVector

		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()

		if err := dec.Decode(&v); err != nil {
			tb.Fatalf("%s: %v", path, err)
		}

		if v.Kind == "structure" {
			vectors = append(vectors, v)
		}
	}

	return vectors
}

// vectorData returns the binary packets a vector's input encodes, after
// checking its cleartext and hex expectations.
func vectorData(t *testing.T, v *structureVector) []byte {

	t.Helper()

	if v.Inputs.Cleartext != "" {
		msg, err := armor.DecodeCleartext([]byte(v.Inputs.Cleartext))
		if err != nil {
			t.Fatalf("armor.DecodeCleartext() error = %v", err)
		}

		if v.Expected.Text != nil && string(msg.Text) != *v.Expected.Text {
			t.Errorf("cleartext = %q, want %q", msg.Text, *v.Expected.Text)
		}

		return msg.Signature.Data
	}

	block, err := armor.Decode([]byte(v.Inputs.Armored))
	if err != nil {
		t.Fatalf("armor.Decode() error = %v", err)
	}

	if v.Inputs.BinaryHex != "" {
		checkBinaryHex(t, v.Inputs.BinaryHex, block.Data)
	}

	return block.Data
}

// checkBinaryHex checks that a source's hex dump parses to the same
// packets as the armored data. Their header formats may differ.
func checkBinaryHex(t *testing.T, binaryHex string, armored []byte) {

	t.Helper()

	raw, err := hex.DecodeString(binaryHex)
	if err != nil {
		t.Fatal(err)
	}

	fromHex, err := packet.Parse(raw)
	if err != nil {
		t.Fatalf("Parse(binary_hex) error = %v", err)
	}

	fromArmor, err := packet.Parse(armored)
	if err != nil {
		t.Fatalf("Parse(armored) error = %v", err)
	}

	if !reflect.DeepEqual(fromHex, fromArmor) {
		t.Errorf("binary_hex parsed to %#v, armor to %#v", fromHex, fromArmor)
	}
}

// checkPackets parses data packet by packet, comparing each packet's
// facts with want and its serialization with its original octets.
func checkPackets(t *testing.T, data []byte, want []map[string]any) {

	t.Helper()

	var i int

	for off := 0; off < len(data); i++ {
		p, n, err := packet.ParseFirst(data[off:])
		if err != nil {
			t.Fatalf("packet %d: ParseFirst() error = %v", i, err)
		}

		format := packet.FormatOpenPGP
		if data[off]&0x40 == 0 {
			format = packet.FormatLegacy
		}

		again, err := packet.AppendFormat(nil, p, format)
		if err != nil {
			t.Fatalf("packet %d: AppendFormat() error = %v", i, err)
		}

		if !bytes.Equal(again, data[off:off+n]) {
			t.Errorf("packet %d: serialized as %X, want the original %X", i, again, data[off:off+n])
		}

		if i < len(want) {
			checkFacts(t, i, p, format, want[i])
		}

		off += n
	}

	if i != len(want) {
		t.Errorf("parsed %d packets, want %d", i, len(want))
	}
}

// checkFacts compares each fact in want with the same fact of p.
func checkFacts(t *testing.T, i int, p packet.Interface, format packet.Format, want map[string]any) {

	t.Helper()

	got, err := factsOf(p, format)
	if err != nil {
		t.Fatalf("packet %d: %v", i, err)
	}

	for key, w := range want {
		g, ok := got[key]
		if !ok {
			t.Errorf("packet %d (%s): no fact %q", i, p.Tag(), key)

			continue
		}

		if fmt.Sprint(g) != fmt.Sprint(w) {
			t.Errorf("packet %d (%s): %s = %v, want %v", i, p.Tag(), key, g, w)
		}
	}
}

// factsOf returns the facts a vector can state about p, keyed as in
// vector.json.
func factsOf(p packet.Interface, format packet.Format) (map[string]any, error) {

	body, err := p.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("serialize %s: %w", p.Tag(), err)
	}

	facts := map[string]any{"tag": int(p.Tag()), "body_length": len(body), "format": "openpgp"}
	if format == packet.FormatLegacy {
		facts["format"] = "legacy"
	}

	switch p := p.(type) {
	case *packet.PublicKey:
		err = addKeyFacts(facts, p)
	case *packet.SecretKey:
		err = addKeyFacts(facts, &p.Public)
		facts["s2k_usage"] = int(p.Usage)
		facts["s2k_type"] = int(p.S2K.Type)
	case *packet.Signature:
		addSignatureFacts(facts, p)
	case *packet.OnePassSignature:
		facts["version"] = int(p.Version)
	case *packet.PKESK, *packet.SEIPD, *packet.Literal:
		addMessageFacts(facts, p)
	case *packet.Compressed, *packet.UserID, *packet.Marker, *packet.Padding, *packet.Opaque:
	default:
	}

	if err != nil {
		return nil, err
	}

	return facts, nil
}

// addMessageFacts adds the facts of a PKESK, SEIPD or literal packet.
func addMessageFacts(facts map[string]any, p packet.Interface) {

	if pkesk, ok := p.(*packet.PKESK); ok {
		facts["version"] = int(pkesk.Version)
		facts["key_version"] = int(pkesk.KeyVersion)
		facts["recipient_fingerprint"] = fmt.Sprintf("%X", pkesk.Fingerprint)
		facts["algorithm"] = int(pkesk.Algorithm)
	}

	if seipd, ok := p.(*packet.SEIPD); ok {
		facts["version"] = int(seipd.Version)
		facts["cipher"] = int(seipd.Cipher)
		facts["aead"] = int(seipd.AEAD)
		facts["chunk_size"] = int(seipd.ChunkSize)
		facts["salt"] = fmt.Sprintf("%X", seipd.Salt)
	}

	if lit, ok := p.(*packet.Literal); ok {
		facts["literal_data"] = string(lit.Data)
	}
}

// addKeyFacts adds a public key's facts.
func addKeyFacts(facts map[string]any, k *packet.PublicKey) error {

	facts["version"] = int(k.Version)
	facts["created"] = int(k.Created)
	facts["algorithm"] = int(k.Algorithm)

	fp, err := k.Fingerprint()
	if err != nil {
		return fmt.Errorf("fingerprint: %w", err)
	}

	id, err := k.KeyID()
	if err != nil {
		return fmt.Errorf("key ID: %w", err)
	}

	facts["fingerprint"] = fmt.Sprintf("%X", fp)
	facts["key_id"] = fmt.Sprintf("%X", id)

	m, _, err := packet.ParseKeyMaterial(k.Algorithm, k.Material)
	if err != nil {
		return fmt.Errorf("key material: %w", err)
	}

	if m.OID != nil {
		facts["curve_oid"] = fmt.Sprintf("%X", m.OID)
		facts["point"] = fmt.Sprintf("%X", m.MPIs[0].Bytes)
	}

	return nil
}

// addSignatureFacts adds a signature's facts.
func addSignatureFacts(facts map[string]any, s *packet.Signature) {

	facts["version"] = int(s.Version)
	facts["signature_type"] = int(s.Type)
	facts["algorithm"] = int(s.Algorithm)
	facts["hash"] = int(s.Hash)
	facts["hash_prefix"] = fmt.Sprintf("%X", s.HashPrefix[:])

	for _, sub := range slices.Concat(s.Hashed, s.Unhashed) {
		if sub.Type == packet.SubpacketCreationTime {
			facts["creation_time_subpacket"] = int(binary.BigEndian.Uint32(sub.Data))
		}

		if sub.Type == packet.SubpacketIssuerKeyID {
			facts["issuer_key_id"] = fmt.Sprintf("%X", sub.Data)
		}
	}

	if mpis, err := s.MPIs(); err == nil {
		values := make([]string, 0, len(mpis))
		for _, m := range mpis {
			values = append(values, fmt.Sprintf("%X", m.Bytes))
		}

		facts["mpis"] = values
	}
}
