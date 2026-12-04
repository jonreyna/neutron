package keyring

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"
)

// TestStore checks Save, Load and Delete against a fake Secret Service:
// what reaches the service, replacing, separate profiles, unlocking
// through a prompt, and each error case.
func TestStore(t *testing.T) {

	t.Parallel()

	first, second := []byte(`{"uid":"first"}`), []byte(`{"uid":"second, longer than one AES block"}`)

	tests := []struct {
		name string
		// setup configures the fake service before the test runs.
		setup func(f *fakeSecretService)
		run   func(ctx context.Context, s *Store) ([]byte, error)
		want  []byte
		err   error
	}{
		{
			name: "save then load",
			run: func(ctx context.Context, s *Store) ([]byte, error) {
				return saveThenLoad(ctx, s, first)
			},
			want: first,
		},
		{
			name: "save replaces",
			run: func(ctx context.Context, s *Store) ([]byte, error) {

				if err := s.Save(ctx, "default", first); err != nil {
					return nil, err
				}

				return saveThenLoad(ctx, s, second)
			},
			want: second,
		},
		{
			name: "profiles are separate",
			run: func(ctx context.Context, s *Store) ([]byte, error) {

				if err := s.Save(ctx, "work", second); err != nil {
					return nil, err
				}

				return saveThenLoad(ctx, s, first)
			},
			want: first,
		},
		{
			name: "load without a secret",
			run:  func(ctx context.Context, s *Store) ([]byte, error) { return s.Load(ctx, "default") },
			err:  ErrNotFound,
		},
		{
			name: "delete",
			run: func(ctx context.Context, s *Store) ([]byte, error) {

				if err := s.Save(ctx, "default", first); err != nil {
					return nil, err
				}

				if err := s.Delete(ctx, "default"); err != nil {
					return nil, err
				}

				return s.Load(ctx, "default")
			},
			err: ErrNotFound,
		},
		{
			name: "delete without a secret",
			run:  func(ctx context.Context, s *Store) ([]byte, error) { return nil, s.Delete(ctx, "default") },
		},
		{
			name:  "locked collection unlocked by a prompt",
			setup: func(f *fakeSecretService) { f.locked = true },
			run: func(ctx context.Context, s *Store) ([]byte, error) {
				return saveThenLoad(ctx, s, first)
			},
			want: first,
		},
		{
			name:  "prompt dismissed",
			setup: func(f *fakeSecretService) { f.locked, f.dismiss = true, true },
			run:   func(ctx context.Context, s *Store) ([]byte, error) { return nil, s.Save(ctx, "default", first) },
			err:   ErrDismissed,
		},
		{
			name:  "no default collection",
			setup: func(f *fakeSecretService) { f.noDefault = true },
			run:   func(ctx context.Context, s *Store) ([]byte, error) { return nil, s.Save(ctx, "default", first) },
			err:   ErrNoDefaultCollection,
		},
		{
			name:  "no secret service on the bus",
			setup: func(f *fakeSecretService) { f.absent = true },
			run:   func(ctx context.Context, s *Store) ([]byte, error) { return s.Load(ctx, "default") },
			err:   ErrUnavailable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fake := &fakeSecretService{}
			if tc.setup != nil {
				tc.setup(fake)
			}

			store := newFakeSecretService(t, fake)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			got, err := tc.run(ctx, store)
			if !errors.Is(err, tc.err) || !bytes.Equal(got, tc.want) {
				t.Fatalf("got %q, %v, want %q, %v", got, err, tc.want, tc.err)
			}

			if tc.want == nil {
				return
			}

			label, stored, n := fake.item("default")
			if n != 1 || !bytes.Equal(stored, tc.want) || label != "neutron session for profile default" {
				t.Errorf("service holds %d items, %q labeled %q, want one, %q", n, stored, label, tc.want)
			}
		})
	}
}

// TestStoreWithoutBus checks that a Store with no session bus reports the
// Secret Service as unavailable, and as holding nothing when there's no
// bus at all.
func TestStoreWithoutBus(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		env      map[string]string
		notExist bool
	}{
		{name: "no session bus at all", env: map[string]string{}, notExist: true},
		{name: "a bus that isn't running", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:abstract=neutron-keyring-test-nobody"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			s := New(func(k string) string { return tc.env[k] })

			_, err := s.Load(t.Context(), "default")
			if !errors.Is(err, ErrUnavailable) || errors.Is(err, fs.ErrNotExist) != tc.notExist {
				t.Errorf("Load() error = %v, want ErrUnavailable, wrapping fs.ErrNotExist: %v", err, tc.notExist)
			}
		})
	}
}

// saveThenLoad saves secret for the default profile and loads it back.
func saveThenLoad(ctx context.Context, s *Store, secret []byte) ([]byte, error) {

	if err := s.Save(ctx, "default", secret); err != nil {
		return nil, err
	}

	return s.Load(ctx, "default")
}
