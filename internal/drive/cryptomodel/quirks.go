package cryptomodel

// KnownQuirks returns the registry of known-bad historical writer formats.
// Writer format versions 1 and 2 have no recorded bugs yet; any future bug
// found in a shipped writer appends an entry here so readers stay
// backwards-compatible and neutron can warn and repair affected records.
func KnownQuirks() []Quirk { return nil }

// QuirksForWriter returns every [Quirk] matching writer w.
func QuirksForWriter(w WriterIdentity) []Quirk {

	var matched []Quirk
	for _, q := range KnownQuirks() {
		if q.Matches(w) {
			matched = append(matched, q)
		}
	}

	return matched
}
