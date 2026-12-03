package main

// manifestArgs holds the parsed profile name, subcommand, and positional
// arguments for "neutron manifest".
type manifestArgs struct {
	// profile is the target profile name.
	profile string
	// subcmd is the manifest subcommand (get, ls, dump, stats, check, writers).
	subcmd string
	// rest holds remaining positional arguments after the subcommand.
	rest []string
}
