// Package profile finds a neutron profile's state directory and keeps the
// files in it that belong to the profile itself: the Proton session (unless
// it's in the OS secret store) and the client UID.
//
// A profile is named with --profile (default "default"). Its state lives in
// $XDG_STATE_HOME/neutron/<name>/, or ~/.local/state/neutron/<name>/ when
// XDG_STATE_HOME is unset or relative. [New] builds a [Profile] from the
// name and an environment lookup.
//
// The session lives in one of two places. With [Profile.Secrets] set to
// an OS secret store (package keyring in the command), it can live there;
// otherwise, or when asked, it lives in session.json, written atomically:
// to a temporary file in the same directory with mode 0600, fsynced,
// renamed into place, and the directory fsynced, inside a 0700 directory.
// [Profile.ReadSession] reads session.json when it exists and the secret
// store otherwise, and refuses a session file that group or others can
// read. [Profile.StoreSessionInSecretStore] and
// [Profile.StoreSessionInFile] are for login: each puts the session in one
// place and removes it from the other. [Profile.WriteSession] is for the
// account package's refresh hook: it writes each rotated session back
// wherever the session lives, falling back to the file if the secret
// store refuses it, so rotated tokens are never lost.
//
// [Profile.ClientUID] returns the client UID that identifies this
// profile's upload drafts to Proton, creating it on first use, so a draft
// left by a crashed run is recognized as the profile's own on the next.
package profile
