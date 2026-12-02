package cryptomodel

// Quirk describes a known-bad historical writer format range, its impact,
// the reader quirk needed to stay backwards-compatible, and the repair mode.
type Quirk struct {
	// BugID is the stable identifier (for example "crypto-0001").
	BugID string `json:"bug_id"`
	// Model is the affected crypto model ID.
	Model string `json:"model"`
	// MinFormat is the lowest affected writer format version (inclusive).
	MinFormat int `json:"min_format"`
	// MaxFormat is the highest affected writer format version (inclusive).
	MaxFormat int `json:"max_format"`
	// Impact classifies what is broken (unreadable by Proton, unreadable by
	// neutron, or weakened security).
	Impact string `json:"impact"`
	// ReaderQuirk names the backwards-compatibility behavior enabled when
	// reading records written by affected versions.
	ReaderQuirk string `json:"reader_quirk"`
	// RepairMode describes how neutron repair rewrites affected records.
	RepairMode string `json:"repair_mode"`
}

// Matches reports whether q applies to writer w.
func (q *Quirk) Matches(w WriterIdentity) bool {

	if q == nil {
		return false
	}

	return q.Model == w.Model && w.Format >= q.MinFormat && w.Format <= q.MaxFormat
}
