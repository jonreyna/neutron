package store

// Entry pairs a manifest record with its relative directory and entry name.
type Entry struct {
	// Dir is the slash-separated relative parent directory, or "" for the root.
	Dir string `json:"dir"`
	// Name is the entry's base name within Dir.
	Name string `json:"name"`
	// Record is the stored manifest metadata for this entry.
	Record Record `json:"record"`
}
