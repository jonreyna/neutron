# neutron

[![CI](https://github.com/jonreyna/neutron/actions/workflows/ci.yml/badge.svg)](https://github.com/jonreyna/neutron/actions/workflows/ci.yml)
[![CodeQL](https://github.com/jonreyna/neutron/actions/workflows/codeql.yml/badge.svg)](https://github.com/jonreyna/neutron/actions/workflows/codeql.yml)

A personal, unofficial Proton Drive client for Linux: fast backup, one-way
sync, watch mode, and restore of a home directory. It's written in Go with the
standard library only. `go.mod` has no `require` lines and there is no `go.sum`.

This isn't a Proton product and isn't affiliated with Proton AG.

## Why "neutron"?

Proton AG's third-party client guidelines forbid using Proton's trademarks in
an app's name, so it needed a name of its own. A neutron sits right next to a
proton in the nucleus, gets along with it just fine, and carries zero charge
(unlike a trademark lawyer).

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
mailbox password if the account has two. The session goes to
`$XDG_STATE_HOME/neutron/<profile>/session.json` (or
`~/.local/state/neutron/<profile>/session.json`), written atomically with mode
`0600` in a `0700` directory. Answers can also be piped in, one per line.

```bash
neutron login --username you@proton.me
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
| Test oracles | `go test -tags oracle ./...` (needs Sequoia's `sq`) and `go test -tags live_proton ./...` (needs the throwaway account and Proton's official `proton-drive` CLI). Plain `go test ./...` never needs either |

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
| Build (linux/amd64, linux/arm64) | `go build -trimpath`, `neutron --help`, `go vet` with the `oracle` and `live_proton` tags, and `go doc` for every package |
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

## The dependency rule

- `TestNoDependencies` (`deps_test.go`) fails `go test ./...` if `go.mod` gains
  a `require` or `tool` line, if `go.sum` appears, or if `go list -m all`
  prints anything besides this module.
- `depguard` in `.golangci.yml` allows only standard-library imports and this
  module's own packages. It also denies `math/rand`, `log`, the broken ciphers
  and hashes, `unsafe`, and `os/exec` outside tests.

The test oracles (`sq`, the official CLI) are programs the tests run, not
dependencies, and only behind build tags.

## Layout

| Path | Contents |
|---|---|
| `cmd/neutron` | The command |
| `internal/` | Everything the command uses (OpenPGP subset, SRP, bcrypt, store, Drive client, sync tool) |
| `testdata/vectors/` | Crypto test vectors, all stored as text |
| `build/` | Build output (ignored) |
