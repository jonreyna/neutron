package store_test

import (
	"fmt"
	"os"

	"github.com/jonreyna/neutron/internal/store"
)

// ExampleOpen opens a store, writes two entries, compacts, and scans a
// directory in sorted name order.
func ExampleOpen() {

	dir, err := os.MkdirTemp("", "neutron-store-example-*")
	if err != nil {
		panic(err)
	}

	defer os.RemoveAll(dir)

	s, err := store.Open(dir)
	if err != nil {
		panic(err)
	}

	defer s.Close()

	recB := store.Record{Kind: store.KindFile, Size: 12, NodeID: "node-b", Status: store.StatusSynced}
	if err := s.Put("docs", "b.txt", &recB); err != nil {
		panic(err)
	}

	recA := store.Record{Kind: store.KindFile, Size: 42, NodeID: "node-a", Status: store.StatusSynced}
	if err := s.Put("docs", "a.txt", &recA); err != nil {
		panic(err)
	}

	if err := s.Compact(); err != nil {
		panic(err)
	}

	for entry, err := range s.Scan("docs") {
		if err != nil {
			panic(err)
		}

		fmt.Printf("%s/%s %s %d\n", entry.Dir, entry.Name, entry.Record.NodeID, entry.Record.Size)
	}
	// Output:
	// docs/a.txt node-a 42
	// docs/b.txt node-b 12
}
