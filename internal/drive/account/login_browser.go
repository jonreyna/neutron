package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

const (
	// defaultAccountURL is Proton's account page.
	defaultAccountURL = "https://account.proton.me"
	// defaultForkPollInterval is how often Proton's official CLI checks
	// for the finished sign-in.
	defaultForkPollInterval = 5 * time.Second
	// defaultForkTimeout is how long Proton's official CLI waits for it.
	defaultForkTimeout = 10 * time.Minute
	// forkClientID is the client ID Proton's account page expects from a
	// Drive client that isn't Proton's own CLI.
	forkClientID = "external-drive"
)

// errNoShowURL reports a [LoginBrowserInput] without its required ShowURL.
var errNoShowURL = errors.New("no show url")

// LoginBrowser signs in through Proton's account page in a browser, the
// way Proton's official CLI does, so the page handles the password, two
// factor authentication and any CAPTCHA, and neutron never sees the
// password. It starts a session fork, shows the sign-in URL with
// in.ShowURL, waits for the user to finish, decrypts the salted key
// passphrase the page sends, and checks that the user and address keys
// unlock with it.
func LoginBrowser(ctx context.Context, in LoginBrowserInput) (Session, error) {

	if in.ShowURL == nil {
		return Session{}, errNoShowURL
	}

	logger := resolveLogger(in.Logger, in.ClientConfig)
	client := newAuthClient(in.ClientConfig, logger)

	fork, err := client.StartSessionFork(ctx)
	if err != nil {
		return Session{}, fmt.Errorf("start session fork: %w", err)
	}

	key := make([]byte, forkKeySize)
	if _, err = io.ReadFull(readerOrRand(in.Rand), key); err != nil {
		return Session{}, fmt.Errorf("generate fork key: %w", err)
	}

	defer clear(key)

	if err = in.ShowURL(ctx, signInURL(in.AccountURL, fork.UserCode, key)); err != nil {
		return Session{}, fmt.Errorf("show sign-in URL: %w", err)
	}

	forked, err := awaitForkedSession(ctx, client, fork.Selector, &in)
	if err != nil {
		return Session{}, err
	}

	keyPass, err := openForkPayload(key, forked.Payload)
	if err != nil {
		return Session{}, err
	}

	session := Session{
		UID:           forked.UID,
		AccessToken:   forked.AccessToken,
		RefreshToken:  forked.RefreshToken,
		KeyPassphrase: keyPass,
	}

	if err = session.Validate(); err != nil {
		ClearSession(&session)

		return Session{}, err
	}

	client.SetCredentials(session.Credentials())
	if _, err = unlockWithLogger(ctx, client, keyPass, logger); err != nil {
		ClearSession(&session)

		return Session{}, err
	}

	logger.InfoContext(ctx, "authenticated proton account through the browser", slog.String(logKeyUID, session.UID))

	return session, nil
}

// signInURL returns the account page URL that completes the fork named
// userCode and encrypts its payload with key. Everything after # stays in
// the browser.
func signInURL(accountURL, userCode string, key []byte) string {

	base := strings.TrimRight(cmp.Or(accountURL, defaultAccountURL), "/")
	payload := "0:" + userCode + ":" + base64.StdEncoding.EncodeToString(key) + ":" + forkClientID

	return base + "/desktop/login?app=drive&pv=3#payload=" + url.QueryEscape(payload)
}

// awaitForkedSession polls for the fork's child session until the user
// finishes signing in, the timeout runs out or ctx ends. Proton answers
// 422 while the sign-in is still pending.
func awaitForkedSession(
	ctx context.Context,
	client *api.Client,
	selector string,
	in *LoginBrowserInput,
) (api.ForkedSessionResponse, error) {

	interval := in.PollInterval
	if interval <= 0 {
		interval = defaultForkPollInterval
	}

	timeout := in.Timeout
	if timeout <= 0 {
		timeout = defaultForkTimeout
	}

	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		forked, err := client.ForkedSession(ctx, selector)
		if err == nil {
			return forked, nil
		}

		var apiErr *api.Error
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
			return api.ForkedSessionResponse{}, fmt.Errorf("fetch forked session: %w", err)
		}

		if !time.Now().Before(deadline) {
			return api.ForkedSessionResponse{}, fmt.Errorf("%w after %s", ErrBrowserSignInTimedOut, timeout)
		}

		select {
		case <-ctx.Done():
			return api.ForkedSessionResponse{}, fmt.Errorf("wait for browser sign-in: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// readerOrRand returns r, or crypto/rand's reader when r is nil.
func readerOrRand(r io.Reader) io.Reader {

	if r == nil {
		return rand.Reader
	}

	return r
}
