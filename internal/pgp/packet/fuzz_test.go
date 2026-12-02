package packet

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
)

// seedVector is the part of a vector.json the fuzz seeds need.
type seedVector struct {
	// Inputs holds the vector's inputs.
	Inputs seedInputs `json:"inputs"`
}

// seedInputs is the inputs object of a vector.
type seedInputs struct {
	// Armored is an armored block, if the vector has one.
	Armored string `json:"armored"`
}

// FuzzParse checks that Parse and Dump never panic, and that every
// packet Parse accepts serializes and parses back to an equal value.
func FuzzParse(f *testing.F) {

	for _, p := range newSamplePackets() {
		data, err := Append(nil, p)
		if err != nil {
			f.Fatal(err)
		}

		f.Add(data)
	}

	for _, data := range vectorSeeds(f) {
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {

		if err := Dump(io.Discard, data); err != nil {
			return
		}

		packets, err := Parse(data)
		if err != nil {
			t.Fatalf("Dump() accepted what Parse() refused: %v", err)
		}

		for _, p := range packets {
			checkReparse(t, p)
		}
	})
}

// checkReparse checks that p serializes and parses back to an equal
// value.
func checkReparse(t *testing.T, p Interface) {

	t.Helper()

	again, err := Append(nil, p)
	if err != nil {
		t.Fatalf("Append(%s) error = %v", p.Tag(), err)
	}

	reparsed, err := Parse(again)
	if err != nil {
		t.Fatalf("Parse(Append(%s)) error = %v", p.Tag(), err)
	}

	if len(reparsed) != 1 || !reflect.DeepEqual(reparsed[0], p) {
		t.Fatalf("round trip changed %#v into %#v", p, reparsed)
	}
}

// vectorSeeds returns the binary data of every armored vector, as fuzz
// seeds.
func vectorSeeds(tb testing.TB) [][]byte {

	tb.Helper()

	paths, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "vectors", "*", "*", "vector.json"))
	if err != nil {
		tb.Fatal(err)
	}

	var seeds [][]byte

	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			tb.Fatal(err)
		}

		var v seedVector

		if err := json.Unmarshal(raw, &v); err != nil {
			tb.Fatal(err)
		}

		if block, err := armor.Decode([]byte(v.Inputs.Armored)); err == nil {
			seeds = append(seeds, block.Data)
		}
	}

	return seeds
}
