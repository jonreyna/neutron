package profile

import "context"

// SecretStore keeps a profile's session in an OS secret store, such as
// the Secret Service that package keyring talks to. Load returns an error
// that wraps [fs.ErrNotExist] when nothing is stored for the profile.
type SecretStore interface {
	// Save stores secret for profile, replacing what was stored before.
	Save(ctx context.Context, profile string, secret []byte) error
	// Load returns the secret stored for profile.
	Load(ctx context.Context, profile string) ([]byte, error)
	// Delete removes the secret stored for profile, if there is one.
	Delete(ctx context.Context, profile string) error
}
