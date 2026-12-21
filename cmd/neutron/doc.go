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
// repair, manifest and version. help, -h, -help and --help print the usage.
//
// login signs in to Proton and writes the profile's session file:
//
//	neutron login [--profile NAME] [--username USER] [--browser]
//	              [--session-store auto|keyring|file] [--api-url URL]
//
// With --browser it signs in the way Proton's official CLI does: it prints
// a URL for Proton's account page, where the user signs in (password, two
// factor and any CAPTCHA), and waits up to 10 minutes for that session.
// neutron never sees the password. Without --browser it prints Proton's
// third-party disclosure, then prompts on stderr for the
// username (unless --username gives it), the password, a two-factor code,
// and the mailbox password, as the account needs them. On a terminal the
// passwords are read with echo off; otherwise every answer is read as one
// line of standard input. The session goes to the OS keyring, the
// freedesktop Secret Service on the session bus (see internal/keyring).
// Where there's none, --session-store auto (the default) says so on
// stderr and writes $XDG_STATE_HOME/neutron/NAME/session.json instead,
// atomically with mode 0600 (see internal/profile); keyring and file pick
// one store without the fallback. Every command reads session.json first
// when it exists, and the keyring otherwise.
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
// sync uploads a local folder to a Drive folder, the backup:
//
//	neutron sync --source DIR --dest /my-files/DIR [--profile NAME] [flags]
//
// It walks DIR, skips what the profile's manifest store shows is unchanged,
// uploads new files and new revisions of changed ones, up to
// --concurrency-files at once (default 32), and with --delete
// moves items deleted locally to Drive's trash (at most --max-delete).
// --dry-run reports what it would do, with --delete listing each item it
// would trash and stopping at --max-delete as a real run would. A run that
// finishes uploads a snapshot of the manifest store to Drive for
// restore --state. When neutron's state directory sits inside DIR (for
// example --source ~ with ~/.local/state/neutron), it is excluded
// automatically.
//
// watch runs an initial reconcile, then keeps the folder in sync from
// inotify events, with the same flags as sync plus --quiet-period,
// --max-delay, --remote-poll and --reconcile-every:
//
//	neutron watch --source DIR --dest /my-files/DIR [--profile NAME] [flags]
//
// A rename or move inside DIR moves the Drive node without uploading it
// again. Transient network, DNS, and server errors during startup are
// retried with capped backoff until the command is canceled, while
// authentication, CAPTCHA, quota, and lock errors exit immediately. Each
// reconcile and a clean stop upload a snapshot of the manifest store to
// Drive. Warnings go to stderr, which the systemd unit in contrib/systemd
// sends to the journal. status prints what a running watch is doing:
//
//	neutron status [--profile NAME]
//
// restore downloads a Drive folder, or with --state the profile's manifest
// store snapshot:
//
//	neutron restore --from /my-files/DIR --to DIR [--overwrite] [--profile NAME]
//	                [--concurrency-folders N] [--concurrency-files N]
//	neutron restore --state [--profile NAME]
//
// It lists up to --concurrency-folders folders (default 8) and downloads up
// to --concurrency-files files (default 12) at once, and skips files that
// already match, so an interrupted restore can be run again.
//
// verify downloads synced files again and checks their SHA-1 (a sample,
// --all, or only one --writer). repair rewrites files uploaded by a writer
// with a known bug (--writer or --bug, with --dry-run to list them). manifest
// inspects the local store: get, ls, dump, stats, check and writers. version
// prints the build version, x-pm-appversion header, crypto writer format, and
// Go toolchain.
//
// --api-url points the network commands at another API, such as the fake
// server in internal/drive/drivetest. Every command prints its flags with
// -h.
//
// Exit codes:
//
//	0    clean run
//	1    some items failed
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
