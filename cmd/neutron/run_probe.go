package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/profile"
)

const (
	// probeHTTPTimeout bounds each HTTP round trip the probe makes.
	probeHTTPTimeout = time.Minute
	// probeRunTimeFormat names each run folder after its UTC start time.
	probeRunTimeFormat = "20060102T150405Z"
	// myFilesRoot is the Drive path every --dest starts with.
	myFilesRoot = "/my-files"
)

// errInvalidDest reports a --dest that isn't a folder under /my-files.
var errInvalidDest = errors.New("invalid dest")

// runProbe checks, with the profile's session, that uploads work end to
// end on the live service. In a new folder under --dest it uploads a tiny
// file and a 6 MiB file, checks that a second upload of the tiny file gets
// a 2500 conflict naming the first, leaves a draft file and a draft
// revision behind on purpose and checks that the next upload deletes each
// one, and reports the Retry-After and x-pm-drive-requirements headers it
// saw. The files stay in Drive so the official CLI and the web app can be
// checked against them.
func runProbe(ctx context.Context, args []string, proc *process) error {

	opts, err := parseProbeFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	session, err := prof.ReadSession(ctx)
	if err != nil {
		return fmt.Errorf("load session: %w", err)
	}

	defer account.ClearSession(&session)

	clientUID, err := prof.ClientUID()
	if err != nil {
		return fmt.Errorf("load client UID: %w", err)
	}

	transport := newProbeTransport(http.DefaultTransport)

	acct, err := account.NewClient(session, &account.ClientConfig{
		API: newAPIConfig(opts.apiURL, &http.Client{Transport: transport, Timeout: probeHTTPTimeout}),
		RefreshHook: func(ctx context.Context, rotated account.Session) error {

			defer account.ClearSession(&rotated)

			return prof.WriteSession(ctx, rotated)
		},
	})
	if err != nil {
		return fmt.Errorf("create account client: %w", err)
	}

	probe, err := newProbeRun(ctx, acct, transport, clientUID, &opts, proc.stdout)
	if err != nil {
		return err
	}

	localDir, err := os.MkdirTemp("", "neutron-probe-*")
	if err != nil {
		return fmt.Errorf("create local directory: %w", err)
	}

	probe.localDir = localDir

	err = probe.run(ctx, path.Base(probe.folderPath))
	if rmErr := os.RemoveAll(localDir); rmErr != nil {
		err = errors.Join(err, fmt.Errorf("remove local directory: %w", rmErr))
	}

	return err
}

// newProbeRun unlocks the account, builds the node store and upload
// client, and creates the run folder under opts.dest.
func newProbeRun(
	ctx context.Context,
	acct *account.Client,
	transport *probeTransport,
	clientUID string,
	opts *probeOptions,
	out io.Writer,
) (*probeRun, error) {

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		return nil, fmt.Errorf("unlock account keys: %w", err)
	}

	client := acct.APIClient()

	store, err := nodes.New(&nodes.Config{API: client, Keyrings: keyrings})
	if err != nil {
		return nil, fmt.Errorf("create node store: %w", err)
	}

	up, err := upload.New(&upload.Config{API: client, Nodes: store, ClientUID: clientUID, Tool: toolVersion()})
	if err != nil {
		return nil, fmt.Errorf("create upload client: %w", err)
	}

	dest, err := store.Resolve(ctx, opts.dest, nodes.ResolveCreate)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", opts.dest, err)
	}

	now := time.Now()
	name := "probe-" + now.UTC().Format(probeRunTimeFormat)

	folder, err := store.CreateFolder(ctx, dest.ID, name, now)
	if err != nil {
		return nil, fmt.Errorf("create folder %s in %s: %w", name, opts.dest, err)
	}

	probe := &probeRun{
		out:        out,
		upload:     up,
		transport:  transport,
		folderID:   folder.ID,
		folderPath: path.Join(opts.dest, name),
	}
	if err := probe.printf("created folder %s\n", probe.folderPath); err != nil {
		return nil, err
	}

	return probe, nil
}

// parseProbeFlags parses and checks the flags of neutron probe.
func parseProbeFlags(args []string, stderr io.Writer) (probeOptions, error) {

	var opts probeOptions

	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.profile, "profile", profile.DefaultName, "profile whose session to use")
	fs.StringVar(&opts.dest, "dest", "", "Drive folder for the probe's run folder, as /my-files/<path>")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL, for testing against a fake server")

	if err := fs.Parse(args); err != nil {
		return probeOptions{}, errorUsage(fmt.Errorf("parse probe flags: %w", err))
	}

	if fs.NArg() > 0 {
		return probeOptions{}, errorUsage(fmt.Errorf("probe: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	dest := path.Clean(opts.dest)
	if !strings.HasPrefix(dest, myFilesRoot+"/") {
		err := fmt.Errorf("%w %q: want a folder under %s/", errInvalidDest, opts.dest, myFilesRoot)

		return probeOptions{}, errorUsage(err)
	}

	opts.dest = dest

	return opts, nil
}

// toolVersion returns the writer identity's tool: "neutron@" and the
// version, channel, and short git revision from the x-pm-appversion header.
func toolVersion() string {

	version := api.DefaultAppVersion()
	if i := strings.IndexByte(version, '@'); i >= 0 {
		version = version[i+1:]
	}

	return "neutron@" + version
}
