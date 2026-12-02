// Package profile finds a neutron profile's state directory and keeps the
// files in it that belong to the profile itself: the Proton session and the
// client UID.
//
// A profile is named with --profile (default "default"). Its state lives in
// $XDG_STATE_HOME/neutron/<name>/, or ~/.local/state/neutron/<name>/ when
// XDG_STATE_HOME is unset or relative. [New] builds a [Profile] from the
// name and an environment lookup.
//
// [Profile.WriteSession] writes session.json atomically: to a temporary
// file in the same directory with mode 0600, fsynced, renamed into place,
// and the directory fsynced, inside a 0700 directory. The account
// package's refresh hook calls it on every token rotation.
// [Profile.ReadSession] refuses a session file that group or others can
// read.
//
// [Profile.ClientUID] returns the client UID that identifies this
// profile's upload drafts to Proton, creating it on first use, so a draft
// left by a crashed run is recognized as the profile's own on the next.
package profile
