package profile

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/account"
)

// Profile is one named neutron profile and the directory its state lives
// in.
type Profile struct {
	// Name is the profile name given with --profile.
	Name string
	// StateDir is the absolute path of the profile's state directory.
	StateDir string
}

const (
	// DefaultName is the profile used when --profile isn't given.
	DefaultName = "default"
	// sessionFile is the session's file name in the state directory.
	sessionFile = "session.json"
	// clientUIDFile is the client UID's file name in the state directory.
	clientUIDFile = "client-uid"
	// clientUIDPrefix starts every generated client UID.
	clientUIDPrefix = "neutron-"
	// dirPerm restricts the state directory to its owner.
	dirPerm os.FileMode = 0o700
	// privatePermMask has the group and other permission bits a private
	// file must not have.
	privatePermMask os.FileMode = 0o077
	// maxNameLen bounds a profile name's length in bytes.
	maxNameLen = 64
	// nameRunes lists the characters a profile name may use.
	nameRunes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"
)

// New returns the profile called name, with its state directory found
// through getenv (os.Getenv outside tests). It doesn't touch the file
// system.
func New(name string, getenv func(string) string) (Profile, error) {

	if err := validateName(name); err != nil {
		return Profile{}, err
	}

	base := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		home := getenv("HOME")
		if !filepath.IsAbs(home) {
			return Profile{}, fmt.Errorf("find state directory: %w: set HOME or XDG_STATE_HOME", ErrNoHome)
		}

		base = filepath.Join(home, ".local", "state")
	}

	return Profile{Name: name, StateDir: filepath.Join(base, "neutron", name)}, nil
}

// SessionPath returns the path of the profile's session file.
func (p Profile) SessionPath() string { return filepath.Join(p.StateDir, sessionFile) }

// ReadSession reads and validates the profile's session. A missing file
// returns [ErrNoSession], and one that group or others can read returns
// [ErrSessionNotPrivate].
func (p Profile) ReadSession() (account.Session, error) {

	path := p.SessionPath()

	//nolint:gosec // G304: the path is built from the validated profile name
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return account.Session{}, fmt.Errorf("profile %q: %w: run neutron login: %w", p.Name, ErrNoSession, err)
	}

	if err != nil {
		return account.Session{}, fmt.Errorf("open session: %w", err)
	}

	defer closeQuietly(f)

	info, err := f.Stat()
	if err != nil {
		return account.Session{}, fmt.Errorf("stat session: %w", err)
	}

	if mode := info.Mode().Perm(); mode&privatePermMask != 0 {
		return account.Session{}, fmt.Errorf("%s has mode %#o: %w: run chmod 600 on it",
			path, mode, ErrSessionNotPrivate)
	}

	var session account.Session
	if err := json.NewDecoder(f).Decode(&session); err != nil {
		account.ClearSession(&session)

		return account.Session{}, fmt.Errorf("decode %s: %w", path, err)
	}

	if err := session.Validate(); err != nil {
		account.ClearSession(&session)

		return account.Session{}, fmt.Errorf("read %s: %w", path, err)
	}

	return session, nil
}

// WriteSession writes session to the profile's session file atomically,
// creating the state directory with mode 0700 if needed.
func (p Profile) WriteSession(session account.Session) error {

	//nolint:gosec // G117: the session file is where the tokens are meant to be kept, with mode 0600
	data, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}

	defer clear(data)

	if err := p.ensureStateDir(); err != nil {
		return err
	}

	return writeFileAtomic(p.StateDir, sessionFile, data)
}

// ClientUID returns the profile's client UID, creating and storing a
// random one on first use.
func (p Profile) ClientUID() (string, error) {

	path := filepath.Join(p.StateDir, clientUIDFile)

	//nolint:gosec // G304: the path is built from the validated profile name
	data, err := os.ReadFile(path)
	if err == nil {
		if uid := strings.TrimSpace(string(data)); uid != "" {
			return uid, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("read client UID: %w", err)
	}

	if err := p.ensureStateDir(); err != nil {
		return "", err
	}

	uid := clientUIDPrefix + rand.Text()
	if err := writeFileAtomic(p.StateDir, clientUIDFile, []byte(uid+"\n")); err != nil {
		return "", err
	}

	return uid, nil
}

// ensureStateDir creates the state directory and sets its mode to 0700,
// which also tightens a directory that already existed.
func (p Profile) ensureStateDir() error {

	if err := os.MkdirAll(p.StateDir, dirPerm); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}

	if err := os.Chmod(p.StateDir, dirPerm); err != nil {
		return fmt.Errorf("restrict state directory: %w", err)
	}

	return nil
}

// validateName checks that name is a usable profile name.
func validateName(name string) error {

	if name == "" || len(name) > maxNameLen || name[0] == '.' || strings.IndexFunc(name, notNameRune) >= 0 {
		return fmt.Errorf("profile %q: %w", name, ErrInvalidName)
	}

	return nil
}

// notNameRune reports whether r can't appear in a profile name.
func notNameRune(r rune) bool {
	return !strings.ContainsRune(nameRunes, r)
}

// closeQuietly closes a file that was only read.
func closeQuietly(f *os.File) {
	//nolint:errcheck,gosec // G104: a read-only file has nothing to flush, so Close can't lose data
	f.Close()
}
