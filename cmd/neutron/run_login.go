package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/profile"
)

const (
	// sessionStoreAuto keeps the session in the OS keyring when there is
	// one, and in session.json otherwise.
	sessionStoreAuto = "auto"
	// sessionStoreKeyring keeps the session in the OS keyring, or fails.
	sessionStoreKeyring = "keyring"
	// sessionStoreFile keeps the session in session.json.
	sessionStoreFile = "file"
	// savedInKeyring finishes the result line of a login whose session
	// went to the keyring.
	savedInKeyring = "saved the session in the OS keyring"
)

// runLogin signs in to Proton and keeps the profile's session in the OS
// keyring or in session.json, as --session-store says. It
// prints Proton's third-party disclosure first. With --browser it prints a
// sign-in URL for Proton's account page and waits for the user to sign in
// there; otherwise it prompts on stderr for whatever the account needs:
// the username unless --username gave it, the password, a two-factor
// code, and the mailbox password.
func runLogin(ctx context.Context, args []string, proc *process) error {

	opts, err := parseLoginFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	if _, err = fmt.Fprintln(proc.stderr, account.Disclosure); err != nil {
		return fmt.Errorf("write disclosure: %w", err)
	}

	if opts.browser {
		return loginBrowser(ctx, &opts, prof, proc)
	}

	ask := prompt{in: proc.stdin, out: proc.stderr}

	username := opts.username
	if username == "" {
		if username, err = ask.line(ctx, "Proton username: "); err != nil {
			return err
		}
	}

	session, err := account.Login(ctx, account.LoginInput{
		Username: username,
		Password: func(ctx context.Context) ([]byte, error) { return ask.secret(ctx, "Password: ") },
		TOTP: func(ctx context.Context) (string, error) {
			return ask.line(ctx, "Two-factor code: ")
		},
		MailboxPassword: func(ctx context.Context) ([]byte, error) {
			return ask.secret(ctx, "Mailbox password: ")
		},
		ClientConfig: newAPIConfig(opts.apiURL, nil),
	})
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}

	defer account.ClearSession(&session)

	where, err := storeLoginSession(ctx, prof, session, opts.sessionStore, proc)
	if err != nil {
		return err
	}

	if _, err = fmt.Fprintf(proc.stdout, "logged in as %s and %s\n", username, where); err != nil {
		return fmt.Errorf("write result: %w", err)
	}

	return nil
}

// loginBrowser signs in through Proton's account page, the way Proton's
// official CLI does, and keeps the profile's session.
func loginBrowser(ctx context.Context, opts *loginOptions, prof profile.Profile, proc *process) error {

	session, err := account.LoginBrowser(ctx, account.LoginBrowserInput{
		ShowURL: func(_ context.Context, signInURL string) error {
			_, err := fmt.Fprintf(proc.stderr, "Open this URL in a browser and sign in to Proton "+
				"(it can be on another device). Waiting up to 10 minutes:\n%s\n", signInURL)
			if err != nil {
				return fmt.Errorf("write sign-in URL: %w", err)
			}

			return nil
		},
		ClientConfig: newAPIConfig(opts.apiURL, nil),
	})
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}

	defer account.ClearSession(&session)

	where, err := storeLoginSession(ctx, prof, session, opts.sessionStore, proc)
	if err != nil {
		return err
	}

	if _, err = fmt.Fprintf(proc.stdout, "logged in through the browser and %s\n", where); err != nil {
		return fmt.Errorf("write result: %w", err)
	}

	return nil
}

// storeLoginSession keeps a new session where store says, and returns
// what it did, to finish the login's result line. With [sessionStoreAuto]
// it tries the OS keyring and falls back to the session file, saying why
// on stderr.
func storeLoginSession(
	ctx context.Context, prof profile.Profile, session account.Session, store string, proc *process,
) (string, error) {

	inFile := "wrote " + prof.SessionPath()

	switch store {
	case sessionStoreFile:
		if err := prof.StoreSessionInFile(ctx, session); err != nil {
			return "", fmt.Errorf("save session: %w", err)
		}

		return inFile, nil
	case sessionStoreKeyring:
		if err := prof.StoreSessionInSecretStore(ctx, session); err != nil {
			return "", fmt.Errorf("save session: %w", err)
		}

		return savedInKeyring, nil
	}

	keyringErr := prof.StoreSessionInSecretStore(ctx, session)
	if keyringErr == nil {
		return savedInKeyring, nil
	}

	if err := prof.StoreSessionInFile(ctx, session); err != nil {
		return "", fmt.Errorf("save session: %w", errors.Join(keyringErr, err))
	}

	const note = "the OS keyring didn't take the session, so it went to a file: %v\n"
	if _, err := fmt.Fprintf(proc.stderr, note, keyringErr); err != nil {
		return "", fmt.Errorf("write keyring note: %w", err)
	}

	return inFile, nil
}

// parseLoginFlags parses the flags of neutron login.
func parseLoginFlags(args []string, stderr io.Writer) (loginOptions, error) {

	var opts loginOptions

	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.profile, "profile", profile.DefaultName, "profile to write the session for")
	fs.StringVar(&opts.username, "username", "", "Proton username or email (prompted for when empty)")
	fs.BoolVar(&opts.browser, "browser", false,
		"sign in through Proton's account page in a browser, which handles any CAPTCHA")
	fs.StringVar(&opts.sessionStore, "session-store", sessionStoreAuto,
		"where to keep the session: keyring (the OS keyring), file (session.json), "+
			"or auto (the keyring when there is one)")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL, for testing against a fake server")

	if err := fs.Parse(args); err != nil {
		return loginOptions{}, errorUsage(fmt.Errorf("parse login flags: %w", err))
	}

	if fs.NArg() > 0 {
		return loginOptions{}, errorUsage(fmt.Errorf("login: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	switch opts.sessionStore {
	case sessionStoreAuto, sessionStoreKeyring, sessionStoreFile:
	default:
		return loginOptions{}, errorUsage(fmt.Errorf("login: %w %q", errUnknownSessionStore, opts.sessionStore))
	}

	return opts, nil
}

// newAPIConfig returns the API client configuration for baseURL (empty
// means production) and httpClient (nil means the default).
func newAPIConfig(baseURL string, httpClient *http.Client) *api.ClientConfig {
	return &api.ClientConfig{BaseURL: baseURL, HTTPClient: httpClient}
}
