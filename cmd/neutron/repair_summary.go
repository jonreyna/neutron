package main

// repairSummary records counts produced by one "neutron repair" execution.
type repairSummary struct {
	// repairedLocal counts records rewritten from matching local files.
	repairedLocal int
	// repairedQuirk counts records rewritten after downloading via a quirk.
	repairedQuirk int
	// unrecoverable counts records with neither a matching local file nor a
	// readable remote copy.
	unrecoverable int
	// failed counts records whose rewrite failed due to an unexpected error.
	failed int
}
