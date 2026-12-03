package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/profile"
)

// runLogin signs in to Proton and writes the profile's session file. It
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

	prof, err := profile.New(opts.profile, proc.getenv)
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

	if err = prof.WriteSession(session); err != nil {
		return fmt.Errorf("save session: %w", err)
	}

	_, err = fmt.Fprintf(proc.stdout, "logged in as %s and wrote %s\n", username, prof.SessionPath())
	if err != nil {
		return fmt.Errorf("write result: %w", err)
	}

	return nil
}

// loginBrowser signs in through Proton's account page, the way Proton's
// official CLI does, and writes the profile's session file.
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

	if err = prof.WriteSession(session); err != nil {
		return fmt.Errorf("save session: %w", err)
	}

	_, err = fmt.Fprintf(proc.stdout, "logged in through the browser and wrote %s\n", prof.SessionPath())
	if err != nil {
		return fmt.Errorf("write result: %w", err)
	}

	return nil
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
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL, for testing against a fake server")

	if err := fs.Parse(args); err != nil {
		return loginOptions{}, errorUsage(fmt.Errorf("parse login flags: %w", err))
	}

	if fs.NArg() > 0 {
		return loginOptions{}, errorUsage(fmt.Errorf("login: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	return opts, nil
}

// newAPIConfig returns the API client configuration for baseURL (empty
// means production) and httpClient (nil means the default).
func newAPIConfig(baseURL string, httpClient *http.Client) *api.ClientConfig {
	return &api.ClientConfig{BaseURL: baseURL, HTTPClient: httpClient}
}
