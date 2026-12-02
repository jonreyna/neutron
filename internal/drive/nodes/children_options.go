package nodes

// ChildrenOptions configures folder child listing in
// [Store.ChildrenWithOptions].
type ChildrenOptions struct {
	// FoldersOnly restricts the listing to folder links.
	FoldersOnly bool
}
