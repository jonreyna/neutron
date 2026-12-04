package profile

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// Secrets is the OS secret store the session can be kept in instead
	// of session.json; nil keeps it in the file.
	Secrets SecretStore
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
	// maxSessionLen bounds how much of a session file is read; a session
	// is a few hundred bytes.
	maxSessionLen = 64 << 10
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

// ReadSession reads and validates the profile's session: from
// session.json when that file exists, and otherwise from Secrets. A
// profile with neither returns [ErrNoSession]. One with no file whose
// Secrets fails, such as a keyring that hasn't started yet, returns the
// store's error instead, so a service manager retries rather than giving
// up for want of a login. A session file that group or others can read
// returns [ErrSessionNotPrivate].
func (p Profile) ReadSession(ctx context.Context) (account.Session, error) {

	session, err := p.readSessionFile()
	if !errors.Is(err, ErrNoSession) || p.Secrets == nil {
		return session, err
	}

	data, err := p.Secrets.Load(ctx, p.Name)
	if errors.Is(err, fs.ErrNotExist) {
		return account.Session{}, fmt.Errorf("profile %q: %w: run neutron login: %w", p.Name, ErrNoSession, err)
	}

	if err != nil {
		return account.Session{}, fmt.Errorf("profile %q has no session file, and the OS secret store failed: %w",
			p.Name, err)
	}

	defer clear(data)

	return decodeSession("the OS secret store", data)
}

// WriteSession stores session where the profile's session lives now: in
// session.json if that file exists or the profile has no Secrets, and in
// Secrets otherwise. Token refreshes call it with each rotated session.
// If Secrets refuses the session, it goes to session.json instead, so
// rotated tokens are never lost; the next login moves it back.
func (p Profile) WriteSession(ctx context.Context, session account.Session) error {

	_, err := os.Stat(p.SessionPath())

	switch {
	case err == nil || p.Secrets == nil:
		return p.writeSessionFile(session)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("check session file: %w", err)
	}

	data, err := encodeSession(session)
	if err != nil {
		return err
	}

	defer clear(data)

	if p.Secrets.Save(ctx, p.Name, data) != nil {
		return p.writeSessionFile(session)
	}

	return nil
}

// StoreSessionInFile writes session to session.json and removes any copy
// from Secrets, on a best-effort basis: a copy left there is never read
// while the file exists.
func (p Profile) StoreSessionInFile(ctx context.Context, session account.Session) error {

	if err := p.writeSessionFile(session); err != nil {
		return err
	}

	if p.Secrets != nil {
		//nolint:errcheck,gosec // G104: best effort, as documented; the file now wins over the store
		p.Secrets.Delete(ctx, p.Name)
	}

	return nil
}

// StoreSessionInSecretStore saves session in Secrets and removes
// session.json, which would otherwise be read first. It returns
// [ErrNoSecretStore] for a profile without Secrets.
func (p Profile) StoreSessionInSecretStore(ctx context.Context, session account.Session) error {

	if p.Secrets == nil {
		return fmt.Errorf("profile %q: %w", p.Name, ErrNoSecretStore)
	}

	data, err := encodeSession(session)
	if err != nil {
		return err
	}

	defer clear(data)

	if err := p.Secrets.Save(ctx, p.Name, data); err != nil {
		return fmt.Errorf("save session in the OS secret store: %w", err)
	}

	if err := os.Remove(p.SessionPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove the old session file: %w", err)
	}

	return nil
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

// readSessionFile reads and validates session.json. A missing file
// returns [ErrNoSession], and one that group or others can read returns
// [ErrSessionNotPrivate].
func (p Profile) readSessionFile() (account.Session, error) {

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

	data, err := io.ReadAll(io.LimitReader(f, maxSessionLen))
	if err != nil {
		return account.Session{}, fmt.Errorf("read %s: %w", path, err)
	}

	defer clear(data)

	return decodeSession(path, data)
}

// writeSessionFile writes session to session.json atomically, creating
// the state directory with mode 0700 if needed.
func (p Profile) writeSessionFile(session account.Session) error {

	data, err := encodeSession(session)
	if err != nil {
		return err
	}

	defer clear(data)

	if err := p.ensureStateDir(); err != nil {
		return err
	}

	return writeFileAtomic(p.StateDir, sessionFile, data)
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

// encodeSession returns session as JSON, the form both session.json and
// the secret store keep. The caller clears it when done.
func encodeSession(session account.Session) ([]byte, error) {

	//nolint:gosec // G117: the encoding is for the session file or the secret store, where tokens are meant to be kept
	data, err := json.Marshal(session)
	if err != nil {
		return nil, fmt.Errorf("encode session: %w", err)
	}

	return data, nil
}

// decodeSession decodes and validates a session read from where.
func decodeSession(where string, data []byte) (account.Session, error) {

	var session account.Session
	if err := json.Unmarshal(data, &session); err != nil {
		account.ClearSession(&session)

		return account.Session{}, fmt.Errorf("decode session from %s: %w", where, err)
	}

	if err := session.Validate(); err != nil {
		account.ClearSession(&session)

		return account.Session{}, fmt.Errorf("read session from %s: %w", where, err)
	}

	return session, nil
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
