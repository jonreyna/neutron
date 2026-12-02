package main

// probeOptions holds the parsed flags of neutron probe.
type probeOptions struct {
	// profile names the profile whose session the probe uses.
	profile string
	// dest is the Drive folder the probe writes its run folder into, as
	// /my-files/<path>.
	dest string
	// apiURL overrides Proton's API base URL; empty uses production.
	apiURL string
}
