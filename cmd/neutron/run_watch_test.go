package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/watch"
)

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
