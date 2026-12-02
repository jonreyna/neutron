package store

// sideFiles bundles the profile metadata, writer registry and dirty set
// loaded from disk when opening or checking a store.
type sideFiles struct {
	// meta is the decoded meta.json contents.
	meta Meta
	// writers is the decoded writers.json slice.
	writers []WriterInfo
	// dirty is the set of remote node IDs loaded from dirty.
	dirty map[string]struct{}
}
