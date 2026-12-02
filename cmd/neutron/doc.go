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
// repair and manifest. This skeleton recognizes them, prints the usage
// for help, -h, -help and --help, and reports every other command as not
// implemented yet. Each command arrives with its step in the plan.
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
// main stays thin: it calls run with the arguments and the standard
// streams, prints any error to stderr, and exits with the code the error
// maps to.
package main
