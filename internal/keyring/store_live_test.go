//go:build live_keyring

package keyring_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"github.com/jonreyna/neutron/internal/keyring"
)

// TestStoreLive saves, loads and deletes a throwaway secret in the real
// Secret Service of the desktop session running the test, under a random
// profile name so it can't touch a real profile's session. It's one
// end-to-end scenario against outside state, so it has no table. Run it
// with: go test -tags live_keyring ./internal/keyring
func TestStoreLive(t *testing.T) {

	t.Parallel()

	s := keyring.New(os.Getenv)
	profile := "live-test-" + rand.Text()
	secret := []byte(`{"uid":"live test, not a real session"}`)

	t.Cleanup(func() {

		// t.Context is canceled before cleanup runs.
		if err := s.Delete(context.WithoutCancel(t.Context()), profile); err != nil {
			t.Errorf("clean up %s: %v", profile, err)
		}
	})

	if err := s.Save(t.Context(), profile, secret); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	got, err := s.Load(t.Context(), profile)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Load() = %q, %v, want %q", got, err, secret)
	}

	if err := s.Delete(t.Context(), profile); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	if _, err := s.Load(t.Context(), profile); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("Load() after Delete error = %v, want ErrNotFound", err)
	}
}
