package profile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jonreyna/neutron/internal/profile"
)

// TestProfileLockExclusive verifies that a profile lock excludes a second
// caller with ErrLocked and can be re-acquired after Release.
func TestProfileLockExclusive(t *testing.T) {

	t.Parallel()

	env := map[string]string{"XDG_STATE_HOME": t.TempDir()}
	prof, err := profile.New("work", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("profile.New: %v", err)
	}

	first, err := prof.Lock()
	if err != nil {
		t.Fatalf("first Lock: %v", err)
	}

	if _, err = prof.Lock(); !errors.Is(err, profile.ErrLocked) {
		t.Fatalf("second Lock err = %v, want ErrLocked", err)
	}

	if err = first.Release(); err != nil {
		t.Fatalf("first Release: %v", err)
	}

	// Double release is a safe no-op.
	if err = first.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}

	again, err := prof.Lock()
	if err != nil {
		t.Fatalf("re-acquire Lock after Release: %v", err)
	}

	if err = again.Release(); err != nil {
		t.Fatalf("again Release: %v", err)
	}
}

// TestProfileReadConfig verifies missing config files return ok=false and
// present JSON configs decode cleanly.
func TestProfileReadConfig(t *testing.T) {

	t.Parallel()

	cfgHome := t.TempDir()
	env := map[string]string{
		"XDG_STATE_HOME":  t.TempDir(),
		"XDG_CONFIG_HOME": cfgHome,
	}
	getenv := func(k string) string { return env[k] }

	prof, err := profile.New("backup", getenv)
	if err != nil {
		t.Fatalf("profile.New: %v", err)
	}

	if _, found, readErr := prof.ReadConfig(getenv); readErr != nil || found {
		t.Fatalf("ReadConfig(missing) = (%v, %v), want (false, nil)", found, readErr)
	}

	cfgPath, err := prof.ConfigPath(getenv)
	if err != nil {
		t.Fatalf("ConfigPath: %v", err)
	}

	if err = os.MkdirAll(filepath.Dir(cfgPath), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	body := `{"source":"/data","dest":"/my-files/data","excludes":["*.tmp"],"on_change":"skip"}`
	if err = os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, found, err := prof.ReadConfig(getenv)
	if err != nil || !found {
		t.Fatalf("ReadConfig(present) = (%+v, %v, %v)", got, found, err)
	}

	if got.Source != "/data" || got.Dest != "/my-files/data" || got.OnChange != "skip" || len(got.Excludes) != 1 {
		t.Fatalf("unexpected FileConfig: %+v", got)
	}
}
