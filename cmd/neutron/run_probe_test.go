package main

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/profile"
)

// probeTestUser and probeTestPassword sign in to the fake server.
const (
	probeTestUser     = "probe@proton.me"
	probeTestPassword = "probe-pw"
)

// TestRunProbe runs neutron probe end to end against the fake server: one
// login, then every check, with a rate limit and a drive requirements
// header to report. It then lists the run folder to check that exactly the
// three committed files are there and no draft is left.
//
//nolint:paralleltest // one end-to-end scenario; the table cases are in TestRunProbeFailures
func TestRunProbe(t *testing.T) {

	srv := drivetest.New(&drivetest.Config{DriveRequirements: "test-requirement"})
	t.Cleanup(srv.Close)

	if err := srv.ConfigureAccount(&drivetest.AccountConfig{Username: probeTestUser, Password: probeTestPassword}); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	env := newTestEnv(t)
	loginForProbe(t, srv, env)

	srv.AddFault(new(drivetest.FaultRateLimit("/drive/v2/shares/my-files", "1", 1)))

	var stdout, stderr bytes.Buffer
	proc := newTestProcess(t, "", env, &stdout, &stderr)
	err := run(t.Context(), []string{"probe", "--dest", "/my-files/checks/", "--api-url", srv.URL()}, proc)
	if err != nil {
		t.Fatalf("probe: %v\nstdout:\n%s\nstderr:\n%s", err, &stdout, &stderr)
	}

	out := stdout.String()
	t.Logf("probe output:\n%s", out)

	for _, want := range []string{
		`(?m)^created folder /my-files/checks/probe-\d{8}T\d{6}Z$`,
		`(?m)^uploaded tiny\.txt: \d+ bytes in 1 block, SHA-1 [0-9a-f]{40}, revision \S+$`,
		`(?m)^uploaded six-mib\.bin: 6291456 bytes in 2 blocks, `,
		`(?m)^got 2500 for tiny\.txt again, with ConflictLinkID \S+ \(the existing file\)$`,
		`(?m)^left a draft of draft\.txt by stopping \d+ requests after the create, rollback included$`,
		`(?m)^the second upload of draft\.txt deleted its leftover draft first$`,
		`(?m)^left a draft revision on tiny\.txt by stopping \d+ requests after the create$`,
		`(?m)^got 2500 for a new tiny\.txt during its draft revision: ConflictLinkID \S+, ConflictRevisionID \S+, ` +
			`ConflictDraftRevisionID \S+, ConflictDraftClientUID neutron-\S+$`,
		`(?m)^uploaded a revision of tiny\.txt: \d+ bytes`,
		`(?m)^the revision of tiny\.txt deleted its leftover draft revision first$`,
		`(?m)^saw Retry-After: 1$`,
		`(?m)^saw x-pm-drive-requirements: test-requirement$`,
		`(?m)^passed all checks; these files are in /my-files/checks/probe-\d{8}T\d{6}Z:$`,
		`(?m)^  tiny\.txt +\d+ bytes  SHA-1 [0-9a-f]{40}$`,
		`(?m)^  six-mib\.bin +6291456 bytes  SHA-1 [0-9a-f]{40}$`,
		`(?m)^  draft\.txt +\d+ bytes  SHA-1 [0-9a-f]{40}$`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("stdout doesn't match %s:\n%s", want, out)
		}
	}

	folder := regexp.MustCompile(`(?m)^created folder (\S+)$`).FindStringSubmatch(out)
	if folder == nil {
		t.Fatal("no run folder in stdout")
	}

	assertProbeFolder(t, srv, env, folder[1])
}

// TestRunProbeFailures checks the exit codes of a probe that can't start or
// is stopped by the service.
func TestRunProbeFailures(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		login    bool
		fault    *drivetest.Fault
		dest     string
		wantCode int
		wantErr  string
	}{
		{name: "no login", dest: "/my-files/p", wantCode: exitAuth, wantErr: "run neutron login"},
		{name: "a dest outside my-files", dest: "/elsewhere/p", wantCode: exitUsage},
		{name: "the my-files root", dest: "/my-files", wantCode: exitUsage},
		{
			name:     "a CAPTCHA",
			login:    true,
			fault:    new(drivetest.FaultHumanVerification("/drive", 0)),
			dest:     "/my-files/p",
			wantCode: exitHumanVerification,
		},
		{
			name:     "a full quota",
			login:    true,
			fault:    new(drivetest.FaultQuota("/drive/v2/volumes", api.CodeInsufficientVolumeQuota, 0)),
			dest:     "/my-files/p",
			wantCode: exitQuota,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			env := newTestEnv(t)

			apiURL := unusedAPIURL
			if tc.login {
				srv := newLoginServer(t, &drivetest.AccountConfig{Username: probeTestUser, Password: probeTestPassword})
				loginForProbe(t, srv, env)

				if tc.fault != nil {
					srv.AddFault(tc.fault)
				}

				apiURL = srv.URL()
			}

			var stdout, stderr bytes.Buffer
			proc := newTestProcess(t, "", env, &stdout, &stderr)
			err := run(t.Context(), []string{"probe", "--dest", tc.dest, "--api-url", apiURL}, proc)

			if code := exitCodeOf(err); code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (error: %v)\nstdout:\n%s\nstderr:\n%s",
					code, tc.wantCode, err, &stdout, &stderr)
			}

			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// loginForProbe runs neutron login for the default profile in env.
func loginForProbe(t *testing.T, srv *drivetest.Server, env map[string]string) {

	t.Helper()

	var stdout, stderr bytes.Buffer
	proc := newTestProcess(t, probeTestPassword+"\n", env, &stdout, &stderr)
	args := []string{"login", "--username", probeTestUser, "--api-url", srv.URL()}

	if err := run(t.Context(), args, proc); err != nil {
		t.Fatalf("login: %v (stderr: %s)", err, &stderr)
	}
}

// assertProbeFolder lists folderPath with the session in env and checks
// that it holds exactly the probe's three files, each active and committed.
func assertProbeFolder(t *testing.T, srv *drivetest.Server, env map[string]string, folderPath string) {

	t.Helper()

	ctx := t.Context()
	store := newTestStore(ctx, t, srv, env)

	folder, err := store.Resolve(ctx, folderPath, nodes.ResolveExisting)
	if err != nil {
		t.Fatalf("Resolve %s: %v", folderPath, err)
	}

	got := map[string]bool{}
	for node, err := range store.Children(ctx, folder.ID) {
		if err != nil {
			t.Fatalf("Children: %v", err)
		}

		if node.State != api.LinkStateActive || node.ActiveRevisionID == "" {
			t.Errorf("%s: state %v, active revision %q; want an active, committed file",
				node.Name, node.State, node.ActiveRevisionID)
		}

		got[node.Name] = true
	}

	for _, name := range []string{probeTinyName, probeLargeName, probeDraftName} {
		if !got[name] {
			t.Errorf("%s is missing from %s", name, folderPath)
		}
	}

	if len(got) != 3 {
		t.Errorf("%s holds %d entries, want 3", folderPath, len(got))
	}
}

// newTestStore returns a node store signed in with the default profile's
// session in env.
func newTestStore(ctx context.Context, t *testing.T, srv *drivetest.Server, env map[string]string) *nodes.Store {

	t.Helper()

	prof, err := profile.New(profile.DefaultName, func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}

	session, err := prof.ReadSession(ctx)
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}

	client := srv.Client(&api.ClientConfig{Credentials: session.Credentials()})

	keyrings, err := account.Unlock(ctx, client, session.KeyPassphrase)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	store, err := nodes.New(&nodes.Config{API: client, Keyrings: keyrings})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	return store
}
