package pipeline

// mergeCursor tracks the current indices across sorted local dirs, local
// files, and stored manifest entries during a directory merge pass.
type mergeCursor struct {
	// di is the current index into walk.DirResult.Dirs.
	di int
	// fi is the current index into walk.DirResult.Files.
	fi int
	// si is the current index into the sorted store.Entry slice.
	si int
}
