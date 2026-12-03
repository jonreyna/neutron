package main

import "github.com/jonreyna/neutron/internal/store"

// manifestDumpRow is one JSON line printed by "neutron manifest dump".
type manifestDumpRow struct {
	// Dir is the parent directory path relative to the sync root.
	Dir string `json:"dir"`
	// Name is the entry basename.
	Name string `json:"name"`
	// Record is the stored manifest record.
	Record store.Record `json:"record"`
}
