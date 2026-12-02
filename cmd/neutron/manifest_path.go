package main

// manifestPath holds a split (dir, name) manifest store key.
type manifestPath struct {
	// dir is the parent directory relative to the sync root ("" for root).
	dir string
	// name is the entry basename.
	name string
}
