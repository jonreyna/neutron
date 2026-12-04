package main

// loginOptions holds the parsed flags of neutron login.
type loginOptions struct {
	// profile names the profile whose session login writes.
	profile string
	// username is the Proton username or email; empty prompts for it.
	username string
	// browser signs in through Proton's account page in a browser
	// instead of prompting for the password.
	browser bool
	// sessionStore says where to keep the session: auto, keyring or file.
	sessionStore string
	// apiURL overrides Proton's API base URL; empty uses production.
	apiURL string
}
