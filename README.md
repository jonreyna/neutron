# neutron

[![CI](https://github.com/jonreyna/neutron/actions/workflows/ci.yml/badge.svg)](https://github.com/jonreyna/neutron/actions/workflows/ci.yml)
[![CodeQL](https://github.com/jonreyna/neutron/actions/workflows/codeql.yml/badge.svg)](https://github.com/jonreyna/neutron/actions/workflows/codeql.yml)

A personal, unofficial Proton Drive client for Linux: fast backup, one-way
sync, watch mode, and restore of a home directory. It's written in Go with the
standard library only, so it has no third-party dependencies at all.

This isn't a Proton product and isn't affiliated with Proton AG.

## Why I built it

I wanted to back up my Linux home directory to Proton Drive. Proton's official
CLI (`cli-drive@0.9.0`) is a good tool for one-off uploads, downloads and
sharing, but it isn't built for backing up hundreds of thousands of files.
On my home directory it managed about 40 folder creates and 5 file uploads a
minute, grew past 17 GB of memory before I stopped it, and spent hours
checking files it had already uploaded each time I restarted it. Along the way
I found and reported these bugs in it:

- A symlink, socket or FIFO in a folder makes it skip every file after it in
  that folder ([ProtonDriveApps/sdk#75](https://github.com/ProtonDriveApps/sdk/issues/75#issuecomment-7391904083)).
  I had to move 29,610 special files aside to get the upload through.
- Its leftover-draft cleanup can delete a whole existing file, not just the
  draft ([#89](https://github.com/ProtonDriveApps/sdk/issues/89)).
- It keeps uploading after the storage quota runs out ([#91](https://github.com/ProtonDriveApps/sdk/issues/91)).
- `createFolder` doesn't cache the new folder ([#90](https://github.com/ProtonDriveApps/sdk/issues/90)).

It also has no way to keep a folder in sync as it changes. neutron is the tool
I wanted: it keeps a local manifest so a re-run uploads only what changed,
watches the folder with inotify, skips special files one by one and says why,
moves a renamed file in Drive instead of uploading it again, and used at most
101 MiB of memory in every benchmark.

## Benchmarks

On my own paid (Visionary) account on 2026-12-04, with the same 5,200 small
files (59.7 MiB in 350 folders) and 1,110 empty folders for both tools, run one
at a time:

| Test | neutron | Official CLI | |
|---|---|---|---|
| Upload 5,200 files | **5m 35s** (32 file workers) | 10m 48s | 1.9× |
| Run again with nothing changed | **5.8 s** | stopped after 45 min, unfinished | over 450× |
| Create 1,110 empty folders | **52 s** | 5m 04s | 5.8× |
| Download all 5,200 files | **5m 02s** | 14m 18s | 2.8× |
| Peak memory | **42 to 101 MiB** | 171 to 406 MiB | about 4× less |
| CPU for the 5,200-file upload | **24 s** | 65 s | 2.6× less |

With 12 file workers neutron took 12m 28s, a little slower than the CLI, so it
now uses 32 by default: they reached 932 files a minute, where the free
account's limit kept 32 workers to 453. Both downloads matched the source
byte for byte. [BENCHMARKS.md](BENCHMARKS.md) has the setup, every run, the
earlier benchmarks on a free account, and the watch soak.

## neutron and the official CLI

| | neutron | Official CLI |
|---|---|---|
| Platforms | Linux | Linux, macOS, Windows |
| Written in | Go, standard library only | TypeScript on Bun, with 77 npm packages at runtime |
| Sign-in | Browser, or password with two-factor | Browser |
| Session storage | The OS secret store (Secret Service), or a `0600` file | The OS secret store, or `pass` |
| Upload files and folders | Yes | Yes |
| Incremental sync from a local manifest | Yes | No: it checks every file again remotely |
| Keep a folder in sync as it changes (`watch`) | Yes, with inotify and a systemd unit | No |
| Pass local deletes to Drive's trash | Yes (`--delete`, capped by `--max-delete`) | No |
| A local rename or move | Moves the Drive node | A re-upload makes a new copy and leaves the old one |
| Symlinks, sockets, FIFOs, other file systems | Skipped one by one, with a JSONL skip report | Make it skip the files after them ([sdk#75](https://github.com/ProtonDriveApps/sdk/issues/75)) |
| File modification times | Stored, and restored by default | Stored; restored with `--preserve=timestamps` |
| Media types (for web app previews) | From the extension, then the content | Yes |
| Thumbnails | No | Yes, for common image types |
| Restore or download a folder | Yes, resumable | Yes |
| Re-download and check SHA-1 (`verify`) | Yes | No |
| Rewrite files from a known-bad writer (`repair`) | Yes | No |
| Check a running sync from another terminal (`status`) | Yes | No |
| Rename, copy, move, trash, restore from trash | No (moves only through sync) | Yes |
| Sharing, invitations, public links | No | Yes |
| Photos and albums, takeout | No | Yes |
| JSON output for scripts | No | Yes (`--json`) |
| Error reporting to the vendor | None | Sentry, built in |

## No dependencies, smaller supply chain

neutron's `go.mod` has no `require` lines and there is no `go.sum`. The binary
holds Go's standard library and neutron's own code, nothing else. The OpenPGP
subset, SRP, bcrypt, the Drive client, the manifest store, the inotify watcher
and the D-Bus client that reaches the OS keyring are all written here, so the only code it runs is code that's in this
repository or in Go itself.

The official CLI is TypeScript compiled into a 97 MB Bun binary. At the
installed release (SDK `js/v0.22.2`) it bundles 77 npm packages, among them
Proton's OpenPGP fork and Sentry, and its lockfile has 1,447 entries once the
build and test tools are counted. Each of those is a package someone else
publishes, and any of them could be taken over and shipped with a bad release.
That's how most npm supply chain attacks have worked, and a backup tool holds
the keys to everything in your Drive.

Two checks keep it this way:

- `TestNoDependencies` (`deps_test.go`) fails `go test ./...` if `go.mod` gains
  a `require` or `tool` line, if `go.sum` appears, or if `go list -m all`
  prints anything besides this module.
- `depguard` in `.golangci.yml` allows only standard-library imports and this
  module's own packages. It also denies `math/rand`, `log`, the broken ciphers
  and hashes, `unsafe`, and `os/exec` outside tests.

The test oracles (Sequoia's `sq`, the official CLI) are programs the tests run,
not dependencies, and only behind build tags. The tools that build and check
neutron (the Go toolchain and golangci-lint) are pinned by version, and CI
actions are pinned to commit SHAs.

## Getting started

Build it, sign in, check that uploads work, then back up a folder:

```bash
go build -o build/bin/neutron ./cmd/neutron
build/bin/neutron login --browser
build/bin/neutron probe --dest /my-files/neutron-probe
build/bin/neutron sync --source ~ --dest /my-files/home --delete
```

Keep it in sync as files change, and see what it's doing:

```bash
build/bin/neutron watch --source ~ --dest /my-files/home --delete
build/bin/neutron status
```

Get it back:

```bash
build/bin/neutron restore --from /my-files/home --to ~/restore
```

`contrib/systemd/neutron-watch@.service` runs `watch` as a user service, and
`contrib/systemd/neutron-spotcheck@.{service,timer}` runs the monthly
official-CLI spot check (`TestSpotCheck`) for a profile. `neutron version`
prints the build version, `x-pm-appversion` header, and crypto writer format.
`neutron help` lists every command, and `neutron <command> -h` its flags.

## Setup

Once per clone, point git at the versioned hooks:

```bash
git config core.hooksPath .githooks
```

The pre-commit hook runs the full check below before every commit.

## Signing in and checking uploads

`neutron login` signs in to Proton and saves the session for a profile
(`--profile`, default `default`). It shows Proton's third-party disclosure,
then asks for the password, a two-factor code if the account uses one, and the
mailbox password if the account has two. Answers can also be piped in, one
per line.

The session goes to the OS keyring: the freedesktop Secret Service that GNOME
Keyring, KWallet and KeePassXC provide, as "neutron session for profile
<profile>" in the login keyring. It crosses D-Bus encrypted, and a locked
keyring asks for its password the usual way. Where there's no keyring (a
headless server, or a systemd unit that starts before the desktop unlocks it),
login says so and writes `$XDG_STATE_HOME/neutron/<profile>/session.json` (or
`~/.local/state/neutron/<profile>/session.json`) instead, atomically with mode
`0600` in a `0700` directory. `--session-store keyring` or `--session-store
file` picks one and skips the fallback. When a profile has both, the file wins,
so a session saved before this change keeps working; logging in again moves it
into the keyring and removes the file. Token refreshes write the session back
wherever it lives. If the keyring is down when a command starts, it exits with
1 rather than 4, so the watch unit retries instead of waiting for a login.

```bash
neutron login --username you@proton.me
neutron login --username you@proton.me --profile server --session-store file
```

If Proton asks for a CAPTCHA (exit code 5), sign in through the browser
instead, the way Proton's official CLI does. `neutron login --browser` prints
a URL for Proton's account page. Open it on any device and sign in there; the
page handles the password, two-factor code and CAPTCHA, and neutron never sees
the password. neutron waits up to 10 minutes for the sign-in.

```bash
neutron login --browser
```

`neutron probe` checks that uploads work against the live service before
neutron touches real data. It creates a `probe-<UTC time>` folder under
`--dest` and checks, in order, that:

- a tiny file and a 6 MiB file upload;
- uploading the tiny file again gets a 2500 conflict naming the existing file;
- a draft left behind on purpose (by stopping every request after the create)
  is deleted by the next upload of the same name;
- a draft revision left behind the same way is deleted by the next revision.

It also prints what Proton reports when a new file's name matches a file that
has a draft revision open, and any `Retry-After` and `x-pm-drive-requirements`
headers it saw. The files stay in Drive with their SHA-1 digests listed, so you
can check them with Proton's official CLI and the web app.

```bash
neutron probe --dest /my-files/neutron-probe
```

Both commands exit with 4 when signing in fails or the profile has no session,
and with 5 when Proton asks for a CAPTCHA.

## Development commands

There is no Makefile. The `go` command does the work, and
`.githooks/pre-commit` is the one place that pins the golangci-lint version.

| Job | Command |
|---|---|
| Full check, before every commit (the hook) | `.githooks/pre-commit`: `golangci-lint config verify`, `golangci-lint fmt --diff`, `golangci-lint run ./...`, `go vet ./...`, `go test -race ./...`, and the binary guard. golangci-lint runs as `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`, so `go.mod` stays untouched |
| Build | `go build -o build/bin/neutron ./cmd/neutron`. Go embeds the version and git revision, so no `-ldflags` are needed |
| Fuzz one target deeply | `go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=60s ./internal/pgp/packet`. Plain `go test ./...` already runs every seed corpus |
| Benchmarks | `go test -run='^$' -bench=. ./...` |
| Test oracles | `go test -tags oracle ./...` (needs Sequoia's `sq`) and `go test -tags live_proton ./...` (needs the throwaway account and Proton's official `proton-drive` CLI). `go test -tags live_keyring ./internal/keyring` saves, reads and deletes a throwaway secret in your desktop's keyring. Plain `go test ./...` needs none of them |

Never run a bare `go build` in a package directory: it writes the binary in
place. Use `-o build/bin/...`, or `go vet ./...` to compile-check.

## Pull requests and CI

Every change reaches `main` through a pull request. CI
(`.github/workflows/ci.yml`) runs on each pull request, on every push to
`main`, and on Mondays with longer fuzzing:

| Check | What it runs |
|---|---|
| Lint, vet, race tests and binary guard | `.githooks/pre-commit`, the same script as the local hook |
| Shuffled tests and coverage | `go test -race -shuffle=on -count=3 ./...`, then coverage in the job summary and as an artifact |
| Build (linux/amd64, linux/arm64) | `go build -trimpath`, `neutron --help`, `go vet` with the `oracle`, `live_proton` and `live_keyring` tags, and `go doc` for every package |
| Differential tests against sq | `go test -tags oracle ./...` in an Arch Linux container with `sequoia-sq` |
| Fuzz, one job per target | 45 seconds per target on pull requests, 10 minutes on the weekly run; a failing input is kept as an artifact |
| Vulnerability check | `govulncheck`, which also flags known bugs in the pinned Go toolchain |
| Workflow and script lint | `actionlint` and `shellcheck` |
| CodeQL (`.github/workflows/codeql.yml`) | Static security analysis for Go and GitHub Actions (`security-extended`) |

Branch protection on `main` requires pull requests, up-to-date branches, linear
history, `All CI checks`, and both CodeQL jobs before merging (including for
admins). Actions are pinned to commit SHAs, and Dependabot proposes updates to
them. The `live_proton` tests need the throwaway account, so they don't run in
CI.

## Layout

| Path | Contents |
|---|---|
| `cmd/neutron` | The command |
| `internal/` | Everything the command uses (OpenPGP subset, SRP, bcrypt, store, Drive client, sync tool, D-Bus and keyring clients) |
| `testdata/vectors/` | Crypto test vectors, all stored as text |
| `build/` | Build output (ignored) |

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
