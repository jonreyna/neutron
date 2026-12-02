package account

import (
	"fmt"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Session holds the authenticated Proton session tokens and salted key
// passphrase returned by [Login]. It serializes to JSON with snake_case
// fields so callers can persist it atomically with 0600 permissions.
type Session struct {
	// UID is the session identifier sent in x-pm-uid.
	UID string `json:"uid"`
	// AccessToken is the bearer token sent in Authorization.
	AccessToken string `json:"access_token"`
	// RefreshToken is the rotating token exchanged on POST /auth/v4/refresh.
	RefreshToken string `json:"refresh_token"`
	// KeyPassphrase is the salted key passphrase derived during login to
	// unlock the user's OpenPGP keyring on later runs.
	KeyPassphrase []byte `json:"key_passphrase"`
}

// logKeyUID is the slog attribute key for session UIDs.
const logKeyUID = "uid"

// Credentials returns the HTTP [api.Credentials] carried by s.
func (s Session) Credentials() api.Credentials {

	return api.Credentials{
		UID:         s.UID,
		AccessToken: s.AccessToken,
	}
}

// Clone returns a deep copy of s with an independent KeyPassphrase slice.
func (s Session) Clone() Session {

	out := s
	if s.KeyPassphrase != nil {
		out.KeyPassphrase = make([]byte, len(s.KeyPassphrase))
		copy(out.KeyPassphrase, s.KeyPassphrase)
	}

	return out
}

// ClearSession wipes sensitive token and passphrase fields held in s.
func ClearSession(s *Session) {

	if s == nil {
		return
	}

	clear(s.KeyPassphrase)
	s.KeyPassphrase = nil
	s.AccessToken = ""
	s.RefreshToken = ""
}

// Validate checks that s contains the required UID, access token, refresh
// token, and key passphrase fields.
func (s Session) Validate() error {

	if s.UID == "" {
		return fmt.Errorf("%w: missing uid", ErrInvalidSession)
	}

	if s.AccessToken == "" {
		return fmt.Errorf("%w: missing access token", ErrInvalidSession)
	}

	if s.RefreshToken == "" {
		return fmt.Errorf("%w: missing refresh token", ErrInvalidSession)
	}

	if len(s.KeyPassphrase) == 0 {
		return fmt.Errorf("%w: missing key passphrase", ErrInvalidSession)
	}

	return nil
}

// LogValue implements [slog.LogValuer], exposing only the non-secret UID so
// session tokens and key passphrases never leak into structured logs.
func (s Session) LogValue() slog.Value {
	return slog.GroupValue(slog.String(logKeyUID, s.UID))
}
