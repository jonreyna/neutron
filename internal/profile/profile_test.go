package profile

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/account"
)

// TestNew checks how a profile's state directory is found and which names
// are refused.
func TestNew(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name        string
		profileName string
		env         map[string]string
		wantDir     string
		wantErr     error
	}{
		{
			name:        "XDG_STATE_HOME wins",
			profileName: "default",
			env:         map[string]string{"XDG_STATE_HOME": "/state", "HOME": "/home/a"},
			wantDir:     "/state/neutron/default",
		},
		{
			name:        "a relative XDG_STATE_HOME is ignored",
			profileName: "work.v2",
			env:         map[string]string{"XDG_STATE_HOME": "state", "HOME": "/home/a"},
			wantDir:     "/home/a/.local/state/neutron/work.v2",
		},
		{name: "no home", profileName: "default", env: map[string]string{"HOME": "home"}, wantErr: ErrNoHome},
		{name: "an empty name", profileName: "", wantErr: ErrInvalidName},
		{name: "a hidden name", profileName: ".x", wantErr: ErrInvalidName},
		{name: "a parent directory", profileName: "..", wantErr: ErrInvalidName},
		{name: "a path", profileName: "a/b", wantErr: ErrInvalidName},
		{name: "a space", profileName: "a b", wantErr: ErrInvalidName},
		{name: "too long", profileName: strings.Repeat("a", maxNameLen+1), wantErr: ErrInvalidName},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p, err := New(tc.profileName, func(key string) string { return tc.env[key] })
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() error = %v, want %v", err, tc.wantErr)
			}

			if p.StateDir != tc.wantDir {
				t.Errorf("StateDir = %q, want %q", p.StateDir, tc.wantDir)
			}
		})
	}
}

// TestWriteSession checks the session round trip, the file and directory
// modes, and that no temporary file is left behind. A state directory that
// already exists with a wider mode is tightened.
func TestWriteSession(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name        string
		existingDir bool
	}{
		{name: "a new state directory"},
		{name: "an existing state directory", existingDir: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p := newTestProfile(t)
			if tc.existingDir {
				//nolint:gosec // G301: the test checks that a wider existing directory is tightened
				if err := os.MkdirAll(p.StateDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}

			want := newTestSession()
			if err := p.WriteSession(t.Context(), want); err != nil {
				t.Fatalf("WriteSession: %v", err)
			}

			// A second write replaces the first, as a token refresh does.
			want.AccessToken = "rotated"
			if err := p.WriteSession(t.Context(), want); err != nil {
				t.Fatalf("WriteSession again: %v", err)
			}

			assertMode(t, p.StateDir, 0o700)
			assertMode(t, p.SessionPath(), 0o600)

			entries, err := os.ReadDir(p.StateDir)
			if err != nil {
				t.Fatal(err)
			}

			if len(entries) != 1 {
				t.Errorf("state directory holds %d entries, want only %s", len(entries), sessionFile)
			}

			got, err := p.ReadSession(t.Context())
			if err != nil {
				t.Fatalf("ReadSession: %v", err)
			}

			if got.UID != want.UID || got.AccessToken != want.AccessToken ||
				got.RefreshToken != want.RefreshToken || !bytes.Equal(got.KeyPassphrase, want.KeyPassphrase) {
				t.Errorf("ReadSession() = %+v, want %+v", got, want)
			}
		})
	}
}

// TestReadSessionErrors checks the errors for a missing, exposed,
// malformed, and incomplete session file.
func TestReadSessionErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		contents string
		mode     os.FileMode
		wantErr  error
	}{
		{name: "missing", wantErr: ErrNoSession},
		{name: "readable by others", contents: "{}", mode: 0o644, wantErr: ErrSessionNotPrivate},
		{name: "incomplete", contents: `{"uid":"u"}`, mode: 0o600, wantErr: account.ErrInvalidSession},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p := newTestProfile(t)
			if tc.contents != "" {
				writeTestFile(t, p.SessionPath(), tc.contents, tc.mode)
			}

			if _, err := p.ReadSession(t.Context()); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadSession() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("missing wraps fs.ErrNotExist", func(t *testing.T) {

		t.Parallel()

		if _, err := newTestProfile(t).ReadSession(t.Context()); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("ReadSession() error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("malformed", func(t *testing.T) {

		t.Parallel()

		p := newTestProfile(t)
		writeTestFile(t, p.SessionPath(), "not json", 0o600)

		if _, err := p.ReadSession(t.Context()); err == nil {
			t.Fatal("ReadSession() error = nil, want a decode error")
		}
	})
}

// TestClientUID checks that the client UID is created once and then kept.
func TestClientUID(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		existing string
		want     string
	}{
		{name: "created on first use"},
		{name: "kept from an earlier run", existing: "neutron-earlier\n", want: "neutron-earlier"},
		{name: "an empty file is replaced", existing: "\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p := newTestProfile(t)
			if tc.existing != "" {
				writeTestFile(t, filepath.Join(p.StateDir, clientUIDFile), tc.existing, 0o600)
			}

			first, err := p.ClientUID()
			if err != nil {
				t.Fatalf("ClientUID: %v", err)
			}

			if tc.want != "" && first != tc.want {
				t.Errorf("ClientUID() = %q, want %q", first, tc.want)
			}

			if !strings.HasPrefix(first, clientUIDPrefix) || len(first) <= len(clientUIDPrefix) {
				t.Errorf("ClientUID() = %q, want %q and a random suffix", first, clientUIDPrefix)
			}

			second, err := p.ClientUID()
			if err != nil {
				t.Fatalf("ClientUID again: %v", err)
			}

			if second != first {
				t.Errorf("ClientUID() changed from %q to %q", first, second)
			}

			assertMode(t, filepath.Join(p.StateDir, clientUIDFile), 0o600)
		})
	}
}

// newTestProfile returns a profile whose state lives in a fresh temporary
// directory.
func newTestProfile(t *testing.T) Profile {

	t.Helper()

	env := map[string]string{"XDG_STATE_HOME": t.TempDir()}

	p, err := New(DefaultName, func(key string) string { return env[key] })
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return p
}

// newTestSession returns a valid session with fixed values.
func newTestSession() account.Session {

	return account.Session{
		UID:           "uid-1",
		AccessToken:   "access",
		RefreshToken:  "refresh",
		KeyPassphrase: []byte("salted passphrase"),
	}
}

// writeTestFile writes contents to path with mode, creating its directory.
func writeTestFile(t *testing.T, path, contents string, mode os.FileMode) {

	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}

	// WriteFile's mode is filtered by the umask, so set it exactly.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// assertMode fails t unless path has exactly the permission bits want.
func assertMode(t *testing.T, path string, want os.FileMode) {

	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %#o, want %#o", path, got, want)
	}
}
