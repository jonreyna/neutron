package drivetest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// forkedSessionPrefix is the path prefix of GET
// /auth/v4/sessions/forks/{selector}.
const forkedSessionPrefix = "/auth/v4/sessions/forks/"

// forkClientID is the client ID Proton's account page expects in the
// sign-in URL of a Drive client that isn't Proton's own CLI.
const forkClientID = "external-drive"

// errBadSignInURL reports a sign-in URL that isn't the account page's
// desktop login with a well-formed fork payload.
var errBadSignInURL = errors.New("bad sign in url")

// errAccountNotConfigured reports an [Server.ApproveFork] call before
// [Server.ConfigureAccount].
var errAccountNotConfigured = errors.New("account not configured")

// errUnknownUserCode reports an [Server.ApproveFork] call for a fork the
// client never started.
var errUnknownUserCode = errors.New("unknown user code")

// ApproveFork plays the user signing in on Proton's account page for the
// fork whose sign-in URL carried userCode: it encrypts the account's
// salted key passphrase with key, the way the page does, so the client's
// next poll gets the child session.
func (s *Server) ApproveFork(userCode string, key []byte) error {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		return errAccountNotConfigured
	}

	for _, f := range s.auth.forks {
		if f.userCode != userCode {
			continue
		}

		payload, err := sealForkPayload(key, s.auth.keyPassphrase)
		if err != nil {
			return err
		}

		f.payload = payload

		return nil
	}

	return fmt.Errorf("%w %q", errUnknownUserCode, userCode)
}

// ApproveSignIn plays the user opening signInURL and signing in on
// Proton's account page. It checks the URL the way the page reads it
// (the desktop login path, then a fragment payload of a version, the
// user code, the base64 key and the client ID "external-drive") and
// approves that fork with [Server.ApproveFork].
func (s *Server) ApproveSignIn(signInURL string) error {

	base, fragment, ok := strings.Cut(signInURL, "#payload=")
	if !ok || !strings.HasSuffix(base, "/desktop/login?app=drive&pv=3") {
		return fmt.Errorf("%w: %q", errBadSignInURL, signInURL)
	}

	payload, err := url.QueryUnescape(fragment)
	if err != nil {
		return fmt.Errorf("%w: %w", errBadSignInURL, err)
	}

	parts := strings.Split(payload, ":")
	if len(parts) != 4 || parts[0] != "0" || parts[3] != forkClientID {
		return fmt.Errorf("%w: payload %q", errBadSignInURL, payload)
	}

	key, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: key: %w", errBadSignInURL, err)
	}

	return s.ApproveFork(parts[1], key)
}

// routeFork dispatches the session fork routes under
// /auth/v4/sessions/forks. It returns true when the path was handled.
func (s *Server) routeFork(w http.ResponseWriter, r *http.Request) bool {

	if r.Method != http.MethodGet {
		return false
	}

	if r.URL.Path == strings.TrimSuffix(forkedSessionPrefix, "/") {
		s.handleForkStart(w)

		return true
	}

	if selector, ok := strings.CutPrefix(r.URL.Path, forkedSessionPrefix); ok {
		s.handleForkedSession(w, selector)

		return true
	}

	return false
}

// handleForkStart serves GET /auth/v4/sessions/forks.
func (s *Server) handleForkStart(w http.ResponseWriter) {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	selector := s.nextIDLocked("selector")
	userCode := s.nextIDLocked("code")
	s.auth.forks[selector] = &forkRecord{userCode: userCode}

	writeOK(w, api.CodeOK, api.ForkStartResponse{Selector: selector, UserCode: userCode})
}

// handleForkedSession serves GET /auth/v4/sessions/forks/{selector}: 422
// until the fork is approved, then the child session once.
func (s *Server) handleForkedSession(w http.ResponseWriter, selector string) {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	f, ok := s.auth.forks[selector]
	if !ok || f.pulled {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, "invalid selector", nil)

		return
	}

	if f.payload == "" {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, "session fork not ready", nil)

		return
	}

	f.pulled = true
	uid := s.nextIDLocked("uid")
	sess := &authSession{
		uid:          uid,
		accessToken:  s.nextIDLocked("access"),
		refreshToken: s.nextIDLocked("refresh"),
	}
	s.auth.sessions[uid] = sess

	writeOK(w, api.CodeOK, api.ForkedSessionResponse{
		UID:          uid,
		AccessToken:  sess.accessToken,
		RefreshToken: sess.refreshToken,
		Payload:      f.payload,
		UserID:       s.auth.user.ID,
	})
}

// sealForkPayload encrypts the fork payload JSON holding keyPassphrase
// with key: a GCM nonce, the ciphertext and the tag, base64-encoded, with
// "fork" as additional data.
func sealForkPayload(key, keyPassphrase []byte) (string, error) {

	plain, err := json.Marshal(map[string]string{"type": "default", "keyPassword": string(keyPassphrase)})
	if err != nil {
		return "", fmt.Errorf("marshal fork payload: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("fork payload key: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("fork payload cipher: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("fork payload nonce: %w", err)
	}

	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, []byte("fork"))), nil
}
