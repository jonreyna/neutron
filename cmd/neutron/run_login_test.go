package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/profile"
)

// unusedAPIURL is the API URL for cases that must fail before sending any
// request; nothing listens there.
const unusedAPIURL = "http://127.0.0.1:1"

// TestRunLogin checks neutron login against the fake server: the prompts
// it shows, the session file it writes, and the exit codes of its
// failures.
func TestRunLogin(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name        string
		account     drivetest.AccountConfig
		fault       *drivetest.Fault
		args        []string
		stdin       string
		wantPrompts []string
		wantCode    int
	}{
		{
			name:    "one password, username prompted",
			account: drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			stdin:   "alice@proton.me\npw\n",
			wantPrompts: []string{
				account.Disclosure, "Proton username: ", "Password: ",
				// The tests have no session bus, so auto falls back to the file.
				"the OS keyring didn't take the session, so it went to a file",
			},
		},
		{
			name: "two factor and mailbox password, username given",
			account: drivetest.AccountConfig{
				Username:        "alice@proton.me",
				Password:        "pw",
				TOTPCode:        "123456",
				MailboxPassword: "mailbox",
			},
			args:        []string{"--username", "alice@proton.me", "--profile", "work"},
			stdin:       "pw\n123456\nmailbox\n",
			wantPrompts: []string{"Password: ", "Two-factor code: ", "Mailbox password: "},
		},
		{
			name:     "a wrong password",
			account:  drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			args:     []string{"--username", "alice@proton.me"},
			stdin:    "nope\n",
			wantCode: exitAuth,
		},
		{
			name:     "a wrong two-factor code",
			account:  drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw", TOTPCode: "123456"},
			args:     []string{"--username", "alice@proton.me"},
			stdin:    "pw\n654321\n",
			wantCode: exitAuth,
		},
		{
			name:     "a CAPTCHA",
			account:  drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			fault:    new(drivetest.FaultHumanVerification("/auth", 0)),
			args:     []string{"--username", "alice@proton.me"},
			stdin:    "pw\n",
			wantCode: exitHumanVerification,
		},
		{
			name:     "no password",
			account:  drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			args:     []string{"--username", "alice@proton.me"},
			wantCode: exitFailed,
		},
		{
			name:        "the session in a file on request",
			account:     drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			args:        []string{"--username", "alice@proton.me", "--session-store", "file"},
			stdin:       "pw\n",
			wantPrompts: []string{"Password: "},
		},
		{
			name:     "the keyring on request where there is none",
			account:  drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw"},
			args:     []string{"--username", "alice@proton.me", "--session-store", "keyring"},
			stdin:    "pw\n",
			wantCode: exitFailed,
		},
		{
			name:     "an unknown session store",
			args:     []string{"--session-store", "vault"},
			wantCode: exitUsage,
		},
		{
			name:     "an invalid profile",
			args:     []string{"--profile", "../x"},
			wantCode: exitUsage,
		},
		{
			name:     "an extra argument",
			args:     []string{"alice"},
			wantCode: exitUsage,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			// Cases that fail before any request need no server.
			apiURL := unusedAPIURL
			if tc.account.Username != "" {
				srv := newLoginServer(t, &tc.account)
				if tc.fault != nil {
					srv.AddFault(tc.fault)
				}

				apiURL = srv.URL()
			}

			env := newTestEnv(t)
			var stdout, stderr bytes.Buffer
			proc := newTestProcess(t, tc.stdin, env, &stdout, &stderr)
			args := append([]string{"login", "--api-url", apiURL}, tc.args...)

			err := run(t.Context(), args, proc)
			if code := exitCodeOf(err); code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (error: %v, stderr: %s)", code, tc.wantCode, err, &stderr)
			}

			for _, p := range tc.wantPrompts {
				if !strings.Contains(stderr.String(), p) {
					t.Errorf("stderr = %q, want it to contain %q", &stderr, p)
				}
			}

			prof := testProfile(t, args, env)
			if tc.wantCode != 0 {
				if _, err := os.Stat(prof.SessionPath()); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("session file after a failed login: stat error = %v, want not exist", err)
				}

				return
			}

			want := "logged in as alice@proton.me and wrote " + prof.SessionPath() + "\n"
			if stdout.String() != want {
				t.Errorf("stdout = %q, want %q", &stdout, want)
			}

			assertSessionFile(t, prof)
		})
	}
}

// TestRunLoginBrowser checks neutron login --browser against the fake
// server: it prints the disclosure and a sign-in URL, takes the session
// once the user signs in, and writes the session file.
func TestRunLoginBrowser(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		account drivetest.AccountConfig
		args    []string
	}{
		{
			name:    "default profile",
			account: drivetest.AccountConfig{Username: "alice@proton.me", Password: "pw", RequireAuth: true},
		},
		{
			name: "two passwords and two factor, named profile",
			account: drivetest.AccountConfig{
				Username:        "alice@proton.me",
				Password:        "pw",
				MailboxPassword: "mailbox",
				TOTPCode:        "123456",
				RequireAuth:     true,
			},
			args: []string{"--profile", "work"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			srv := newLoginServer(t, &tc.account)
			env := newTestEnv(t)
			stderr := &stderrSignIn{srv: srv}
			var stdout bytes.Buffer
			proc := newTestProcess(t, "", env, &stdout, &bytes.Buffer{})
			proc.stderr = stderr
			args := append([]string{"login", "--browser", "--api-url", srv.URL()}, tc.args...)

			if err := run(t.Context(), args, proc); err != nil {
				t.Fatalf("run: %v (stderr: %s)", err, &stderr.buf)
			}

			if stderr.err != nil {
				t.Fatalf("ApproveSignIn: %v", stderr.err)
			}

			for _, want := range []string{account.Disclosure, "Open this URL in a browser", "https://account.proton.me/desktop/login?"} {
				if !strings.Contains(stderr.buf.String(), want) {
					t.Errorf("stderr = %q, want it to contain %q", &stderr.buf, want)
				}
			}

			if strings.Contains(stderr.buf.String(), "Password: ") {
				t.Errorf("stderr = %q, want no password prompt", &stderr.buf)
			}

			prof := testProfile(t, args, env)
			want := "logged in through the browser and wrote " + prof.SessionPath() + "\n"
			if stdout.String() != want {
				t.Errorf("stdout = %q, want %q", &stdout, want)
			}

			assertSessionFile(t, prof)
		})
	}
}

// newLoginServer starts a fake Drive server with the account in cfg.
func newLoginServer(t *testing.T, cfg *drivetest.AccountConfig) *drivetest.Server {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	if err := srv.ConfigureAccount(cfg); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	return srv
}

// newTestEnv returns an environment whose XDG_STATE_HOME is a fresh
// temporary directory.
func newTestEnv(t *testing.T) map[string]string {

	t.Helper()

	return map[string]string{"XDG_STATE_HOME": t.TempDir(), "HOME": t.TempDir()}
}

// newTestProcess returns a process whose stdin is a pipe holding stdin,
// whose environment is env, and whose output goes to stdout and stderr.
func newTestProcess(t *testing.T, stdin string, env map[string]string, stdout, stderr *bytes.Buffer) *process {

	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() { closeTestFile(t, r) })

	if _, err := w.WriteString(stdin); err != nil {
		t.Fatalf("write stdin: %v", err)
	}

	closeTestFile(t, w)

	return &process{
		stdin:  r,
		stdout: stdout,
		stderr: stderr,
		getenv: func(key string) string { return env[key] },
	}
}

// testProfile returns the profile that args select in env.
func testProfile(t *testing.T, args []string, env map[string]string) profile.Profile {

	t.Helper()

	name := profile.DefaultName
	for i, a := range args {
		if a == "--profile" && i+1 < len(args) {
			name = args[i+1]
		}
	}

	prof, err := profile.New(name, func(key string) string { return env[key] })
	if err != nil {
		return profile.Profile{StateDir: env["XDG_STATE_HOME"]}
	}

	return prof
}

// assertSessionFile checks that prof's session file is private, in a
// private directory, and holds a valid session.
func assertSessionFile(t *testing.T, prof profile.Profile) {

	t.Helper()

	for path, want := range map[string]os.FileMode{prof.StateDir: 0o700, prof.SessionPath(): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %#o, want %#o", filepath.Base(path), got, want)
		}
	}

	data, err := os.ReadFile(prof.SessionPath())
	if err != nil {
		t.Fatal(err)
	}

	var session account.Session
	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatalf("decode session file: %v", err)
	}

	if err := session.Validate(); err != nil {
		t.Errorf("session file: %v", err)
	}
}

// closeTestFile closes f, failing t on error.
func closeTestFile(t *testing.T, f *os.File) {

	t.Helper()

	if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		t.Errorf("close %s: %v", f.Name(), err)
	}
}
