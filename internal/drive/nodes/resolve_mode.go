package nodes

// ResolveMode controls whether [Store.Resolve] creates missing folder
// segments along a Drive path.
type ResolveMode int

const (
	// ResolveExisting requires every segment in the path to exist already.
	ResolveExisting ResolveMode = iota
	// ResolveCreate creates any missing path segments as folders.
	ResolveCreate
)
