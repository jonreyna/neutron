package pipeline

// BackendInterface combines the Drive node, file upload, and attribute
// operations required by [Runner].
type BackendInterface interface {
	NodeBackendInterface
	FileBackendInterface
	AttrBackendInterface
}
