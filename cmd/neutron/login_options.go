package main

// loginOptions holds the parsed flags of neutron login.
type loginOptions struct {
	// profile names the profile whose session login writes.
	profile string
	// username is the Proton username or email; empty prompts for it.
	username string
	// apiURL overrides Proton's API base URL; empty uses production.
	apiURL string
}
