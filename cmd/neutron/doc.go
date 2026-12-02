// Command neutron backs up a Linux home directory to Proton Drive, keeps it
// in one-way sync, and restores it. It is a personal, unofficial client
// written with the Go standard library only.
//
// Usage:
//
//	neutron <command> [flags]
//	neutron help
//
// The commands are login, probe, sync, watch, status, restore, verify,
// repair and manifest. help, -h, -help and --help print the usage.
//
// login signs in to Proton and writes the profile's session file:
//
//	neutron login [--profile NAME] [--username USER] [--api-url URL]
//
// It prints Proton's third-party disclosure, then prompts on stderr for the
// username (unless --username gives it), the password, a two-factor code,
// and the mailbox password, as the account needs them. On a terminal the
// passwords are read with echo off; otherwise every answer is read as one
// line of standard input. The session goes to
// $XDG_STATE_HOME/neutron/NAME/session.json, written atomically with mode
// 0600 (see internal/profile).
//
// probe checks uploads against the live service with the profile's
// session:
//
//	neutron probe --dest /my-files/DIR [--profile NAME] [--api-url URL]
//
// In a new probe-<UTC time> folder under DIR it uploads a tiny file and a
// 6 MiB file, checks that a second upload of the tiny file gets a 2500
// conflict naming the first, leaves a draft file and a draft revision
// behind by stopping every request after their create (rollback included)
// and checks that the next upload deletes each, and prints the IDs Proton
// reports for a name conflict on a file with an open draft revision, plus
// any Retry-After and x-pm-drive-requirements headers. The files stay in
// Drive, listed with their SHA-1 digests, for checking with Proton's
// official CLI and the web app.
//
// --api-url points either command at another API, such as the fake server
// in internal/drive/drivetest. The other commands are reported as not
// implemented yet.
//
// Exit codes:
//
//	0    clean run
//	1    some items failed, or the command is not implemented yet
//	2    usage error
//	3    quota exceeded
//	4    authentication failed
//	5    CAPTCHA (human verification) required
//	6    another neutron process is using this profile
//	130  canceled by a signal
//
// main stays thin: it calls run with a context that SIGINT and SIGTERM
// cancel, the arguments, the standard streams and the environment, prints
// any error to stderr, and exits with the code the error maps to.
package main
