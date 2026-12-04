package profile

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"sync"
)

// fakeSecretStore is a [SecretStore] in memory. With down set, every call
// fails, as a keyring that isn't running does.
type fakeSecretStore struct {
	mu      sync.Mutex
	secrets map[string][]byte
	down    bool
}

// errFakeStoreDown is what a fakeSecretStore marked down returns.
var errFakeStoreDown = errors.New("fake store down")

// Save stores a copy of secret for profile.
func (f *fakeSecretStore) Save(_ context.Context, profile string, secret []byte) error {

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.down {
		return errFakeStoreDown
	}

	if f.secrets == nil {
		f.secrets = map[string][]byte{}
	}

	f.secrets[profile] = append([]byte(nil), secret...)

	return nil
}

// Load returns a copy of profile's secret, or an error wrapping
// [fs.ErrNotExist].
func (f *fakeSecretStore) Load(_ context.Context, profile string) ([]byte, error) {

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.down {
		return nil, errFakeStoreDown
	}

	secret, ok := f.secrets[profile]
	if !ok {
		return nil, fmt.Errorf("profile %q: %w", profile, fs.ErrNotExist)
	}

	return append([]byte(nil), secret...), nil
}

// Delete removes profile's secret.
func (f *fakeSecretStore) Delete(_ context.Context, profile string) error {

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.down {
		return errFakeStoreDown
	}

	delete(f.secrets, profile)

	return nil
}

// snapshot returns a copy of every stored secret.
func (f *fakeSecretStore) snapshot() map[string][]byte {

	f.mu.Lock()
	defer f.mu.Unlock()

	return maps.Clone(f.secrets)
}
