package profile

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/account"
)

// TestReadSessionSources checks where ReadSession finds the session:
// session.json first, then the secret store, and the errors when neither
// has one.
func TestReadSessionSources(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		// file and stored put a session with that access token in
		// session.json and in the store; "" puts none.
		file, stored string
		// badStored puts JSON that isn't a session in the store.
		badStored bool
		down      bool
		want      string
		err       []error
	}{
		{name: "the file wins over the store", file: "file", stored: "store", want: "file"},
		{name: "the store without a file", stored: "store", want: "store"},
		{name: "the file while the store is down", file: "file", down: true, want: "file"},
		{name: "neither", err: []error{ErrNoSession, fs.ErrNotExist}},
		{name: "no file while the store is down", down: true, err: []error{errFakeStoreDown}},
		{name: "a stored session that isn't valid", badStored: true, err: []error{account.ErrInvalidSession}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p, store := newSecretStoreProfile(t, tc.file, tc.stored)
			if tc.badStored {
				store.secrets = map[string][]byte{p.Name: []byte(`{"uid":"u"}`)}
			}

			store.down = tc.down

			got, err := p.ReadSession(t.Context())
			if errors.Is(err, ErrNoSession) != slices.Contains(tc.err, ErrNoSession) {
				t.Errorf("ReadSession() error = %v, want ErrNoSession only for %v", err, tc.err)
			}

			for _, want := range tc.err {
				if !errors.Is(err, want) {
					t.Errorf("ReadSession() error = %v, want %v", err, want)
				}
			}

			if got.AccessToken != tc.want {
				t.Errorf("ReadSession() access token = %q, want %q", got.AccessToken, tc.want)
			}
		})
	}
}

// TestSessionWrites checks where each way of writing a session puts it,
// and what it leaves behind in the other place.
func TestSessionWrites(t *testing.T) {

	t.Parallel()

	writeSession := func(ctx context.Context, p Profile, s account.Session) error { return p.WriteSession(ctx, s) }
	inFile := func(ctx context.Context, p Profile, s account.Session) error { return p.StoreSessionInFile(ctx, s) }
	inStore := func(ctx context.Context, p Profile, s account.Session) error {
		return p.StoreSessionInSecretStore(ctx, s)
	}

	tests := []struct {
		name string
		// file and stored put a session with that access token in
		// session.json and in the store before the write.
		file, stored string
		down         bool
		noStore      bool
		write        func(ctx context.Context, p Profile, s account.Session) error
		err          error
		// wantFile and wantStored are the access tokens left in each
		// place; "" means none.
		wantFile, wantStored string
	}{
		{name: "a refresh keeps a file session in the file", file: "file", stored: "store", write: writeSession, wantFile: "new", wantStored: "store"},
		{name: "a refresh keeps a stored session in the store", stored: "store", write: writeSession, wantStored: "new"},
		{name: "a refresh falls back to the file while the store is down", down: true, write: writeSession, wantFile: "new"},
		{name: "a refresh without a store writes the file", noStore: true, write: writeSession, wantFile: "new"},
		{name: "moving into the store removes the file", file: "file", write: inStore, wantStored: "new"},
		{name: "the store down keeps the file", file: "file", down: true, write: inStore, err: errFakeStoreDown, wantFile: "file"},
		{name: "no store to move into", noStore: true, write: inStore, err: ErrNoSecretStore},
		{name: "moving into the file removes the stored copy", stored: "store", write: inFile, wantFile: "new"},
		{name: "moving into the file while the store is down", down: true, write: inFile, wantFile: "new"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p, store := newSecretStoreProfile(t, tc.file, tc.stored)
			store.down = tc.down

			if tc.noStore {
				p.Secrets = nil
			}

			session := newTestSession()
			session.AccessToken = "new"

			if err := tc.write(t.Context(), p, session); !errors.Is(err, tc.err) {
				t.Fatalf("write error = %v, want %v", err, tc.err)
			}

			store.down = false

			if got := fileToken(t, p); got != tc.wantFile {
				t.Errorf("session file holds %q, want %q", got, tc.wantFile)
			}

			if got := storedToken(t, p, store); got != tc.wantStored {
				t.Errorf("store holds %q, want %q", got, tc.wantStored)
			}
		})
	}
}

// newSecretStoreProfile returns a test profile with a fake secret store,
// with sessions whose access tokens are file and stored already in
// session.json and the store; "" leaves that place empty.
func newSecretStoreProfile(t *testing.T, file, stored string) (Profile, *fakeSecretStore) {

	t.Helper()

	store := &fakeSecretStore{}
	p := newTestProfile(t)
	p.Secrets = store

	session := newTestSession()

	if file != "" {
		session.AccessToken = file
		if err := p.writeSessionFile(session); err != nil {
			t.Fatalf("write session file: %v", err)
		}
	}

	if stored != "" {
		session.AccessToken = stored

		data, err := encodeSession(session)
		if err != nil {
			t.Fatal(err)
		}

		store.secrets = map[string][]byte{p.Name: data}
	}

	return p, store
}

// fileToken returns the access token in p's session file, or "" if it
// has none.
func fileToken(t *testing.T, p Profile) string {

	t.Helper()

	session, err := p.readSessionFile()
	if errors.Is(err, ErrNoSession) {
		return ""
	}

	if err != nil {
		t.Fatalf("read session file: %v", err)
	}

	return session.AccessToken
}

// storedToken returns the access token of p's session in store, or "" if
// it has none.
func storedToken(t *testing.T, p Profile, store *fakeSecretStore) string {

	t.Helper()

	data, ok := store.snapshot()[p.Name]
	if !ok {
		return ""
	}

	var session account.Session
	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatalf("decode stored session: %v", err)
	}

	return session.AccessToken
}
