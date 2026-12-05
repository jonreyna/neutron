package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/profile"
)

// syncCLIFixture holds an offline drivetest server, logged-in profile state
// directory, and source tree for end-to-end CLI sync tests.
type syncCLIFixture struct {
	// srv is the fake Proton Drive server.
	srv *drivetest.Server
	// env holds XDG_STATE_HOME and XDG_CONFIG_HOME overrides.
	env map[string]string
	// sourceDir is the local source folder to sync.
	sourceDir string
	// prof is the logged-in test profile.
	prof profile.Profile
}

// newSyncCLIFixture sets up drivetest, logs in a throwaway account, writes
// the 0600 session file to prof, and returns a ready fixture.
func newSyncCLIFixture(t *testing.T) *syncCLIFixture {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	const (
		user    = "sync-cli@proton.me"
		testPwd = "sync-cli-secret"
	)

	if err := srv.ConfigureAccount(&drivetest.AccountConfig{Username: user, Password: testPwd}); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	sess, err := account.Login(t.Context(), account.LoginInput{
		Username:     user,
		Password:     func(context.Context) ([]byte, error) { return []byte(testPwd), nil },
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("account.Login: %v", err)
	}

	env := map[string]string{
		"XDG_STATE_HOME":  t.TempDir(),
		"XDG_CONFIG_HOME": t.TempDir(),
	}
	prof, err := profile.New("cli", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("profile.New: %v", err)
	}

	if err = prof.WriteSession(t.Context(), sess); err != nil {
		t.Fatalf("WriteSession: %v", err)
	}

	return &syncCLIFixture{
		srv:       srv,
		env:       env,
		sourceDir: t.TempDir(),
		prof:      prof,
	}
}

// run invokes the CLI entrypoint with args and returns stdout, mapped exit
// code, and error.
func (fx *syncCLIFixture) run(ctx context.Context, args ...string) (string, int, error) {

	var stdout, stderr bytes.Buffer
	err := run(ctx, args, &process{
		stdout: &stdout,
		stderr: &stderr,
		getenv: func(k string) string { return fx.env[k] },
	})

	return stdout.String(), exitCodeOf(err), err
}

// TestSyncDryRunFullRunBenchAndSkipReport tests dry run (zero uploads/store
// mutations), full sync with --skip-report and --bench, unchanged re-run, and
// past-tense output.
func TestSyncDryRunFullRunBenchAndSkipReport(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	if err := os.MkdirAll(filepath.Join(fx.sourceDir, "docs"), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := os.WriteFile(filepath.Join(fx.sourceDir, "docs", "note.txt"), []byte("hello drive"), 0o600); err != nil {
		t.Fatalf("WriteFile(note.txt): %v", err)
	}

	if err := os.WriteFile(filepath.Join(fx.sourceDir, "badname."), []byte("invalid"), 0o600); err != nil {
		t.Fatalf("WriteFile(badname.): %v", err)
	}

	if err := os.WriteFile(filepath.Join(fx.sourceDir, "scratch.tmp"), []byte("excluded"), 0o600); err != nil {
		t.Fatalf("WriteFile(scratch.tmp): %v", err)
	}

	skipReport := filepath.Join(t.TempDir(), "skip.jsonl")

	// Dry run against existing /my-files root makes zero folder creates or uploads.
	fx.srv.ResetRequests()
	stdout, code, err := fx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", fx.sourceDir,
		"--dest", "/my-files",
		"--exclude", "*.tmp",
		"--skip-report", skipReport,
		"--dry-run",
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("dry run = (%v, code %d), want (nil, 0)", err, code)
	}

	if !strings.Contains(stdout, "completed dry run: created 1 folders, uploaded 1 files") {
		t.Fatalf("unexpected dry-run stdout: %q", stdout)
	}

	for _, req := range fx.srv.Requests() {
		if req.Method == http.MethodPost && (strings.HasSuffix(req.Path, "/folders") || strings.HasSuffix(req.Path, "/files")) {
			t.Fatalf("dry run sent write request %s %s", req.Method, req.Path)
		}
	}

	rawSkip, err := os.ReadFile(skipReport)
	if err != nil {
		t.Fatalf("ReadFile(skipReport): %v", err)
	}

	if !strings.Contains(string(rawSkip), `"path":"badname."`) || !strings.Contains(string(rawSkip), `"reason":"invalid_name"`) {
		t.Fatalf("unexpected skip report contents: %q", string(rawSkip))
	}

	// Real sync uploads docs/note.txt and prints benchmark metrics.
	stdout, code, err = fx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", fx.sourceDir,
		"--dest", "/my-files/backup",
		"--exclude", "*.tmp",
		"--bench",
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("sync = (%v, code %d), want (nil, 0)", err, code)
	}

	if !strings.Contains(stdout, "completed sync: created 1 folders, uploaded 1 files") {
		t.Fatalf("unexpected sync stdout: %q", stdout)
	}

	if !strings.Contains(stdout, "measured benchmark:") {
		t.Fatalf("missing benchmark output: %q", stdout)
	}

	// Re-run with nothing changed reports 1 unchanged and 0 uploaded.
	stdout, code, err = fx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", fx.sourceDir,
		"--dest", "/my-files/backup",
		"--exclude", "*.tmp",
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("second sync = (%v, code %d), want (nil, 0)", err, code)
	}

	if !strings.Contains(stdout, "uploaded 0 files") || !strings.Contains(stdout, "unchanged 1") {
		t.Fatalf("unexpected second sync stdout: %q", stdout)
	}
}

// TestSyncFlagValidationAndExitCodes checks usage errors (exit 2), auth
// errors (exit 4), quota (exit 3), CAPTCHA (exit 5), profile lock (exit 6),
// and cancellation (exit 130).
func TestSyncFlagValidationAndExitCodes(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	if err := os.WriteFile(filepath.Join(fx.sourceDir, "one.txt"), []byte("data"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	usageCases := []struct {
		name string
		args []string
	}{
		{name: "missing source", args: []string{"sync", "--profile", "cli", "--dest", "/my-files/a"}},
		{name: "missing dest", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir}},
		{name: "bad dest prefix", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir, "--dest", "/other"}},
		{name: "bad on-change", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir, "--dest", "/my-files/a", "--on-change", "overwrite"}},
		{name: "bad on-conflict", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir, "--dest", "/my-files/a", "--on-conflict", "delete"}},
		{name: "zero concurrency", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir, "--dest", "/my-files/a", "--concurrency-files", "0"}},
		{name: "bad exclude pattern", args: []string{"sync", "--profile", "cli", "--source", fx.sourceDir, "--dest", "/my-files/a", "--exclude", "[unclosed"}},
		{name: "source equals state dir", args: []string{"sync", "--profile", "cli", "--source", fx.prof.StateDir, "--dest", "/my-files/a"}},
		{name: "source equals neutron state root", args: []string{"sync", "--profile", "cli", "--source", filepath.Dir(fx.prof.StateDir), "--dest", "/my-files/a"}},
	}

	for _, tc := range usageCases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			_, code, err := fx.run(t.Context(), tc.args...)
			if err == nil || code != exitUsage {
				t.Fatalf("run(%v) = (%v, code %d), want exitUsage (%d)", tc.args, err, code, exitUsage)
			}
		})
	}

	// Exit 4: missing session on another profile.
	_, code, err := fx.run(
		t.Context(),
		"sync",
		"--profile", "no-session-profile",
		"--source", fx.sourceDir,
		"--dest", "/my-files/a",
		"--api-url", fx.srv.URL(),
	)
	if err == nil || code != exitAuth {
		t.Fatalf("missing session = (%v, code %d), want exitAuth (%d)", err, code, exitAuth)
	}

	// Exit 6: profile lock already held.
	held, err := fx.prof.Lock()
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}

	_, code, err = fx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", fx.sourceDir,
		"--dest", "/my-files/a",
		"--api-url", fx.srv.URL(),
	)
	if relErr := held.Release(); relErr != nil {
		t.Fatalf("Release: %v", relErr)
	}

	if err == nil || code != exitLocked {
		t.Fatalf("locked profile = (%v, code %d), want exitLocked (%d)", err, code, exitLocked)
	}

	// Exit 130: canceled context.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, code, err = fx.run(
		canceledCtx,
		"sync",
		"--profile", "cli",
		"--source", fx.sourceDir,
		"--dest", "/my-files/a",
		"--api-url", fx.srv.URL(),
	)
	if err == nil || code != exitCanceled {
		t.Fatalf("canceled sync = (%v, code %d), want exitCanceled (%d)", err, code, exitCanceled)
	}

	// Exit 3: quota exceeded.
	quotaFx := newSyncCLIFixture(t)
	if err = os.WriteFile(filepath.Join(quotaFx.sourceDir, "q.txt"), []byte("quota"), 0o600); err != nil {
		t.Fatalf("WriteFile(q.txt): %v", err)
	}

	qFault := drivetest.FaultQuota("/drive/v2/volumes/", api.CodeInsufficientQuota, 10)
	quotaFx.srv.AddFault(&qFault)
	_, code, err = quotaFx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", quotaFx.sourceDir,
		"--dest", "/my-files",
		"--api-url", quotaFx.srv.URL(),
	)
	if err == nil || code != exitQuota {
		t.Fatalf("quota sync = (%v, code %d), want exitQuota (%d)", err, code, exitQuota)
	}

	// Exit 5: human verification (CAPTCHA).
	capFx := newSyncCLIFixture(t)
	if err = os.WriteFile(filepath.Join(capFx.sourceDir, "c.txt"), []byte("captcha"), 0o600); err != nil {
		t.Fatalf("WriteFile(c.txt): %v", err)
	}

	cFault := drivetest.FaultHumanVerification("/drive/v2/volumes/", 10)
	capFx.srv.AddFault(&cFault)
	_, code, err = capFx.run(
		t.Context(),
		"sync",
		"--profile", "cli",
		"--source", capFx.sourceDir,
		"--dest", "/my-files",
		"--api-url", capFx.srv.URL(),
	)
	if err == nil || code != exitHumanVerification {
		t.Fatalf("captcha sync = (%v, code %d), want exitHumanVerification (%d)", err, code, exitHumanVerification)
	}
}

// TestStateDirExcludePattern checks automatic state-root exclusion patterns
// when neutron's state directory sits inside --source, outside it, or under
// a path containing glob metacharacters.
func TestStateDirExcludePattern(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name     string
		source   string
		stateDir string
		want     string
	}{
		{
			name:     "home directory with XDG default state",
			source:   "/home/monk",
			stateDir: "/home/monk/.local/state/neutron/default",
			want:     "/.local/state/neutron/",
		},
		{
			name:     "XDG_STATE_HOME as source excludes neutron root",
			source:   "/home/monk/.local/state",
			stateDir: "/home/monk/.local/state/neutron/default",
			want:     "/neutron/",
		},
		{
			name:     "state outside source needs no pattern",
			source:   "/home/monk/Documents",
			stateDir: "/home/monk/.local/state/neutron/default",
			want:     "",
		},
		{
			name:     "glob metacharacters in relative path are escaped",
			source:   "/tmp/home",
			stateDir: "/tmp/home/a[1]*?/neutron/default",
			want:     `/a\[1]\*\?/neutron/`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got := stateDirExcludePattern(tc.source, tc.stateDir)
			if got != tc.want {
				t.Fatalf("stateDirExcludePattern(%q, %q) = %q, want %q", tc.source, tc.stateDir, got, tc.want)
			}

			if got != "" {
				m, err := filter.NewMatcher([]string{got})
				if err != nil {
					t.Fatalf("NewMatcher(%q): %v", got, err)
				}

				rel, err := filepath.Rel(tc.source, filepath.Dir(tc.stateDir))
				if err != nil {
					t.Fatalf("filepath.Rel: %v", err)
				}

				if _, excluded := m.MatchDir(filepath.ToSlash(rel)); !excluded {
					t.Fatalf("pattern %q did not match %q", got, rel)
				}
			}
		})
	}
}

// TestSyncAutoExcludesStateDirInsideSource verifies backing up a home-like
// source directory that contains $XDG_STATE_HOME/neutron succeeds and never
// uploads session or manifest files from any profile.
func TestSyncAutoExcludesStateDirInsideSource(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	homeDir := t.TempDir()
	xdgState := filepath.Join(homeDir, ".local", "state")
	fx.env["HOME"] = homeDir
	fx.env["XDG_STATE_HOME"] = xdgState

	sess, err := fx.prof.ReadSession(t.Context())
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}

	homeProf, err := profile.New("default", func(k string) string { return fx.env[k] })
	if err != nil {
		t.Fatalf("profile.New(default): %v", err)
	}

	if err = homeProf.WriteSession(t.Context(), sess); err != nil {
		t.Fatalf("WriteSession(default): %v", err)
	}

	otherDir := filepath.Join(xdgState, "neutron", "other")
	if err = os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(other): %v", err)
	}

	if err = os.WriteFile(filepath.Join(otherDir, "session.json"), []byte(`{"secret":"never"}`), 0o600); err != nil {
		t.Fatalf("WriteFile(other session): %v", err)
	}

	if err = os.WriteFile(filepath.Join(homeDir, "readme.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatalf("WriteFile(readme.txt): %v", err)
	}

	stdout, code, runErr := fx.run(
		t.Context(),
		"sync",
		"--profile", "default",
		"--source", homeDir,
		"--dest", "/my-files/home",
		"--api-url", fx.srv.URL(),
	)
	if runErr != nil || code != 0 {
		t.Fatalf("home sync = (%v, code %d), want (nil, 0)", runErr, code)
	}

	if !strings.Contains(stdout, "uploaded 1 files") {
		t.Fatalf("expected exactly 1 uploaded file, got stdout: %q", stdout)
	}

	dumpOut, dumpCode, dumpErr := fx.run(t.Context(), "manifest", "dump", "--profile", "default")
	if dumpErr != nil || dumpCode != 0 {
		t.Fatalf("manifest dump = (%v, code %d), want (nil, 0)", dumpErr, dumpCode)
	}

	if strings.Contains(dumpOut, "session.json") || strings.Contains(dumpOut, ".local/state/neutron") {
		t.Fatalf("state files leaked into manifest:\n%s", dumpOut)
	}
}
