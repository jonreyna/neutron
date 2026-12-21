package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive"
	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/watch"
)

// errUnsupportedScheme simulates a permanent URL scheme error in tests.
var errUnsupportedScheme = errors.New("unsupported scheme")

// errCorruptResponse simulates a generic non-network startup failure in tests.
var errCorruptResponse = errors.New("corrupt response")

// TestWatchSecondInstanceExitsWithCode6 verifies that starting a second
// "neutron watch" on the same profile while one holds the profile lock exits
// with exit code 6 (exitLocked).
func TestWatchSecondInstanceExitsWithCode6(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	lock, err := fx.prof.Lock()
	if err != nil {
		t.Fatalf("acquire initial profile lock: %v", err)
	}

	t.Cleanup(func() {
		if relErr := lock.Release(); relErr != nil {
			t.Errorf("release initial lock: %v", relErr)
		}
	})

	_, code, runErr := fx.run(
		t.Context(),
		"watch",
		"--profile", fx.prof.Name,
		"--source", fx.sourceDir,
		"--dest", "/my-files/watch-lock",
		"--api-url", fx.srv.URL(),
	)
	if !errors.Is(runErr, profile.ErrLocked) {
		t.Fatalf("second watch err = %v, want profile.ErrLocked", runErr)
	}

	if code != exitLocked {
		t.Fatalf("exitCode = %d, want %d (exitLocked)", code, exitLocked)
	}
}

// TestWatchRejectsRemotePollBelowMinimum verifies --remote-poll < 30s fails
// with a usage error (exit code 2).
func TestWatchRejectsRemotePollBelowMinimum(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	_, code, err := fx.run(
		t.Context(),
		"watch",
		"--profile", fx.prof.Name,
		"--source", fx.sourceDir,
		"--dest", "/my-files/watch-badpoll",
		"--remote-poll", "10s",
	)
	if !errors.Is(err, errInvalidWatchFlag) {
		t.Fatalf("err = %v, want errInvalidWatchFlag", err)
	}

	if code != exitUsage {
		t.Fatalf("exitCode = %d, want %d", code, exitUsage)
	}
}

// TestStatusOutputFormatsAllFields verifies "neutron status" prints missing
// state cleanly and formats running status, unwatched subtrees, and paused
// deletions with recovery guidance.
func TestStatusOutputFormatsAllFields(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	out, _, err := fx.run(t.Context(), "status", "--profile", fx.prof.Name)
	if err != nil {
		t.Fatalf("status before run: %v", err)
	}

	if !strings.Contains(out, "watch has not run yet") {
		t.Fatalf("missing initial status message: %q", out)
	}

	st := watch.Status{
		Profile:           fx.prof.Name,
		PID:               4242,
		State:             watch.StateRunning,
		Source:            fx.sourceDir,
		Dest:              "/my-files/work",
		WatchedDirs:       12,
		Uploads:           5,
		Moves:             2,
		Deletes:           1,
		Reconciles:        3,
		LastReconcile:     time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC),
		UnwatchedSubtrees: []string{"huge/archive"},
		DeletesPaused:     true,
		PausedDeletes:     []string{"old/a.txt", "old/b.txt"},
	}
	if writeErr := watch.WriteStatus(fx.prof.StateDir, &st); writeErr != nil {
		t.Fatalf("WriteStatus: %v", writeErr)
	}

	got, _, err := fx.run(t.Context(), "status", "--profile", fx.prof.Name)
	if err != nil {
		t.Fatalf("status after WriteStatus: %v", err)
	}

	for _, want := range []string{
		"profile: " + fx.prof.Name,
		"state: running (pid 4242)",
		"watched dirs: 12",
		"activity: 5 uploaded, 2 moved, 1 deleted, 3 reconciles",
		"unwatched subtrees (reconciled periodically): huge/archive",
		"deletions paused: exceeded --max-delete window",
		"paused delete: old/a.txt",
		"paused delete: old/b.txt",
		"neutron sync --profile " + fx.prof.Name + " --delete",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("status output missing %q:\n%s", want, got)
		}
	}
}

// TestWatchCLIUploadsChangeAndUpdatesStatus runs "neutron watch" end-to-end
// against drivetest, creates a file, stops cleanly on context cancel, and
// checks "neutron status".
func TestWatchCLIUploadsChangeAndUpdatesStatus(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	done := make(chan error, 1)
	go func() {
		_, _, runErr := fx.run(
			ctx,
			"watch",
			"--profile", fx.prof.Name,
			"--source", fx.sourceDir,
			"--dest", "/my-files/watch-cli",
			"--quiet-period", "100ms",
			"--max-delay", "1s",
			"--remote-poll", "30s",
			"--reconcile-every", "1h",
			"--api-url", fx.srv.URL(),
		)
		done <- runErr
	}()

	waitForStatusCondition(t, fx.prof.StateDir, "running status.json", cancel, func(st watch.Status) bool {
		return st.State == watch.StateRunning
	})

	if err := os.WriteFile(filepath.Join(fx.sourceDir, "live.txt"), []byte("from-cli"), 0o600); err != nil {
		t.Fatalf("write live.txt: %v", err)
	}

	waitForStatusCondition(t, fx.prof.StateDir, "watch upload", cancel, func(st watch.Status) bool {
		return st.Uploads >= 1
	})

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("watch CLI returned error on cancel: %v", err)
	}

	got, _, err := fx.run(t.Context(), "status", "--profile", fx.prof.Name)
	if err != nil {
		t.Fatalf("status after stop: %v", err)
	}

	if !strings.Contains(got, "state: stopped") || !strings.Contains(got, "1 uploaded") {
		t.Fatalf("unexpected stopped status:\n%s", got)
	}

	// Verify watch uploaded a state snapshot containing live.txt that
	// "neutron restore --state" can recover into a clean state directory.
	sess, err := fx.prof.ReadSession(t.Context())
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}

	freshEnv := map[string]string{
		"XDG_STATE_HOME":  t.TempDir(),
		"XDG_CONFIG_HOME": fx.env["XDG_CONFIG_HOME"],
	}
	freshProf, err := profile.New(fx.prof.Name, func(k string) string { return freshEnv[k] })
	if err != nil {
		t.Fatalf("profile.New(fresh): %v", err)
	}

	if err = freshProf.WriteSession(t.Context(), sess); err != nil {
		t.Fatalf("WriteSession(fresh): %v", err)
	}

	fx.env = freshEnv
	_, restoreCode, restoreErr := fx.run(
		t.Context(),
		"restore",
		"--state",
		"--profile", fx.prof.Name,
		"--api-url", fx.srv.URL(),
	)
	if restoreErr != nil || restoreCode != 0 {
		t.Fatalf("restore --state after watch = (%v, code %d), want (nil, 0)", restoreErr, restoreCode)
	}

	getOut, getCode, getErr := fx.run(t.Context(), "manifest", "get", "--profile", fx.prof.Name, "live.txt")
	if getErr != nil || getCode != 0 || !strings.Contains(getOut, "synced") {
		t.Fatalf("manifest get live.txt = (%q, code %d, err %v), want synced record", getOut, getCode, getErr)
	}
}

// TestWatchAutoExcludesStateDirInsideSource verifies "neutron watch" works
// when --source contains $XDG_STATE_HOME/neutron (such as --source ~) and
// never uploads files under the state root.
func TestWatchAutoExcludesStateDirInsideSource(t *testing.T) {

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

	homeProf, err := profile.New("home", func(k string) string { return fx.env[k] })
	if err != nil {
		t.Fatalf("profile.New(home): %v", err)
	}

	if err = homeProf.WriteSession(t.Context(), sess); err != nil {
		t.Fatalf("WriteSession(home): %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	done := make(chan error, 1)
	go func() {
		_, _, runErr := fx.run(
			ctx,
			"watch",
			"--profile", "home",
			"--source", homeDir,
			"--dest", "/my-files/watch-home",
			"--quiet-period", "100ms",
			"--max-delay", "1s",
			"--remote-poll", "30s",
			"--reconcile-every", "1h",
			"--api-url", fx.srv.URL(),
		)
		done <- runErr
	}()

	waitForStatusCondition(t, homeProf.StateDir, "home watch running", cancel, func(st watch.Status) bool {
		return st.State == watch.StateRunning
	})

	if err = os.WriteFile(filepath.Join(homeDir, "note.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile(note.txt): %v", err)
	}

	waitForStatusCondition(t, homeProf.StateDir, "home watch upload", cancel, func(st watch.Status) bool {
		return st.Uploads >= 1
	})

	cancel()
	if err = <-done; err != nil {
		t.Fatalf("home watch stopped with error: %v", err)
	}

	dumpOut, dumpCode, dumpErr := fx.run(t.Context(), "manifest", "dump", "--profile", "home")
	if dumpErr != nil || dumpCode != 0 {
		t.Fatalf("manifest dump = (%v, code %d), want (nil, 0)", dumpErr, dumpCode)
	}

	if strings.Contains(dumpOut, "session.json") || strings.Contains(dumpOut, ".local/state/neutron") {
		t.Fatalf("state files leaked into watch manifest:\n%s", dumpOut)
	}
}

// TestIsTransientWatchStartupError verifies transient network, DNS, timeout,
// rate-limit, and 5xx failures retry during watch startup while permanent,
// auth, CAPTCHA, quota, lock, and canceled errors do not.
func TestIsTransientWatchStartupError(t *testing.T) {

	t.Parallel()

	dnsErr := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: &net.DNSError{
			Err:         "Temporary failure in name resolution",
			Name:        "mail.proton.me",
			IsTemporary: true,
		},
	}
	netUnreachErr := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: syscall.ENETUNREACH,
	}
	timeoutURLErr := &url.Error{
		Op:  "Get",
		URL: "https://mail.proton.me/api/core/v4/users",
		Err: context.DeadlineExceeded,
	}
	badSchemeURLErr := &url.Error{
		Op:  "Get",
		URL: "bad://mail.proton.me",
		Err: errUnsupportedScheme,
	}

	tests := []struct {
		name      string
		err       error
		cancelCtx bool
		want      bool
	}{
		{name: "nil error", err: nil, want: false},
		{name: "dns lookup failure", err: fmt.Errorf("unlock account keys: %w", dnsErr), want: true},
		{name: "network unreachable op error", err: fmt.Errorf("fetch user: %w", netUnreachErr), want: true},
		{name: "http timeout url error", err: timeoutURLErr, want: true},
		{name: "unexpected eof", err: fmt.Errorf("read response: %w", io.ErrUnexpectedEOF), want: true},
		{name: "rate limited 429", err: &api.Error{Status: http.StatusTooManyRequests}, want: true},
		{name: "server error 503", err: &api.Error{Status: http.StatusServiceUnavailable}, want: true},
		{name: "client error 400", err: &api.Error{Status: http.StatusBadRequest}, want: false},
		{name: "client error 403", err: &api.Error{Status: http.StatusForbidden}, want: false},
		{name: "unsupported scheme url error", err: badSchemeURLErr, want: false},
		{name: "expired session exit 4", err: fmt.Errorf("unlock: %w", account.ErrSessionExpired), want: false},
		{name: "captcha exit 5", err: fmt.Errorf("unlock: %w", drive.ErrHumanVerification), want: false},
		{name: "quota exceeded exit 3", err: fmt.Errorf("unlock: %w", drive.ErrQuotaExceeded), want: false},
		{name: "profile locked exit 6", err: fmt.Errorf("lock: %w", profile.ErrLocked), want: false},
		{name: "generic non-network error", err: errCorruptResponse, want: false},
		{name: "canceled parent context", err: dnsErr, cancelCtx: true, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			ctx := t.Context()
			if test.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got := isTransientWatchStartupError(ctx, test.err)
			if got != test.want {
				t.Fatalf("isTransientWatchStartupError(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

// TestRetryWatchStartup verifies retryWatchStartup backs off on transient
// errors, stops immediately on fatal errors, and exits cleanly when
// canceled during backoff.
func TestRetryWatchStartup(t *testing.T) {

	t.Parallel()

	transientDNS := &net.DNSError{
		Err:         "Temporary failure in name resolution",
		Name:        "mail.proton.me",
		IsTemporary: true,
	}

	tests := []struct {
		name           string
		errs           []error
		baseBackoff    time.Duration
		maxBackoff     time.Duration
		cancelOnCall   int
		wantCalls      int
		wantErr        error
		wantLogSnippet string
	}{
		{
			name:        "succeeds on first attempt",
			errs:        []error{nil},
			baseBackoff: 5 * time.Millisecond,
			maxBackoff:  10 * time.Millisecond,
			wantCalls:   1,
		},
		{
			name:           "retries transient errors until ready",
			errs:           []error{transientDNS, &api.Error{Status: http.StatusServiceUnavailable}, nil},
			baseBackoff:    5 * time.Millisecond,
			maxBackoff:     10 * time.Millisecond,
			wantCalls:      3,
			wantLogSnippet: "deferred watch startup after transient error",
		},
		{
			name:        "returns fatal auth error without retrying",
			errs:        []error{account.ErrSessionExpired},
			baseBackoff: 5 * time.Millisecond,
			maxBackoff:  10 * time.Millisecond,
			wantCalls:   1,
			wantErr:     account.ErrSessionExpired,
		},
		{
			name:           "stops during backoff when canceled",
			errs:           []error{transientDNS, transientDNS},
			baseBackoff:    time.Hour,
			maxBackoff:     time.Hour,
			cancelOnCall:   1,
			wantCalls:      1,
			wantErr:        context.Canceled,
			wantLogSnippet: "deferred watch startup after transient error",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			var (
				logs     bytes.Buffer
				calls    int
				cancelWG sync.WaitGroup
			)

			defer cancelWG.Wait()

			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
			expected := &syncClients{}

			got, err := retryWatchStartup(
				ctx,
				test.baseBackoff,
				test.maxBackoff,
				logger,
				func(context.Context) (*syncClients, error) {

					calls++
					if test.cancelOnCall == calls {
						cancelWG.Go(func() {
							time.Sleep(10 * time.Millisecond)
							cancel()
						})
					}

					index := min(calls-1, len(test.errs)-1)
					if test.errs[index] != nil {
						return nil, test.errs[index]
					}

					return expected, nil
				},
			)

			if calls != test.wantCalls {
				t.Fatalf("calls = %d, want %d", calls, test.wantCalls)
			}

			if test.wantLogSnippet != "" && !strings.Contains(logs.String(), test.wantLogSnippet) {
				t.Fatalf("logs missing %q:\n%s", test.wantLogSnippet, logs.String())
			}

			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("err = %v, want %v", err, test.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}

			if got != expected {
				t.Fatalf("clients = %p, want %p", got, expected)
			}
		})
	}
}

// TestWatchRetriesTransientStartupNetworkError verifies end-to-end "neutron
// watch" recovers after boot-time DNS failures and exits cleanly with status
// 0 when canceled while waiting for the network.
func TestWatchRetriesTransientStartupNetworkError(t *testing.T) {

	t.Parallel()

	dnsErr := &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: &net.DNSError{
			Err:         "Temporary failure in name resolution",
			Name:        "mail.proton.me",
			IsTemporary: true,
		},
	}

	tests := []struct {
		name      string
		failCount int32
		offline   bool
	}{
		{name: "recovers after boot DNS failures", failCount: 5},
		{name: "exits cleanly when canceled while offline", failCount: -1, offline: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			fx := newSyncCLIFixture(t)
			transport := &watchStartupTransport{
				base:      http.DefaultTransport,
				failCount: test.failCount,
				err:       dnsErr,
			}

			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)

			var (
				stdout bytes.Buffer
				stderr bytes.Buffer
			)

			done := make(chan error, 1)
			go func() {
				done <- run(
					ctx,
					[]string{
						"watch",
						"--profile", fx.prof.Name,
						"--source", fx.sourceDir,
						"--dest", "/my-files/watch-startup-retry",
						"--quiet-period", "100ms",
						"--max-delay", "1s",
						"--remote-poll", "30s",
						"--reconcile-every", "1h",
						"--api-url", fx.srv.URL(),
					},
					&process{
						stdout:              &stdout,
						stderr:              &stderr,
						getenv:              func(key string) string { return fx.env[key] },
						transport:           transport,
						watchStartupBackoff: 5 * time.Millisecond,
					},
				)
			}()

			if test.offline {
				waitUntilCondition(t, "offline startup retry attempt", cancel, func() bool {
					return transport.calls.Load() >= 5
				})
			} else {
				waitForStatusCondition(t, fx.prof.StateDir, "running after DNS recovery", cancel, func(st watch.Status) bool {
					return st.State == watch.StateRunning
				})
			}

			cancel()
			if err := <-done; err != nil {
				t.Fatalf("watch returned error on cancel: %v (stderr:\n%s)", err, stderr.String())
			}

			if !strings.Contains(stderr.String(), "deferred watch startup after transient error") {
				t.Fatalf("expected startup retry warning in stderr:\n%s", stderr.String())
			}
		})
	}
}

// waitUntilCondition polls cond until it returns true or times out.
func waitUntilCondition(
	t *testing.T,
	desc string,
	cancel context.CancelFunc,
	cond func() bool,
) {

	t.Helper()

	deadline := time.Now().Add(15 * time.Second)
	for {
		if cond() {
			return
		}

		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for %s", desc)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// waitForStatusCondition polls status.json until cond returns true.
func waitForStatusCondition(
	t *testing.T,
	stateDir string,
	desc string,
	cancel context.CancelFunc,
	cond func(watch.Status) bool,
) {

	t.Helper()

	deadline := time.Now().Add(15 * time.Second)
	for {
		st, err := watch.ReadStatus(stateDir)
		if err == nil && cond(st) {
			return
		}

		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for %s", desc)
		}

		time.Sleep(25 * time.Millisecond)
	}
}
