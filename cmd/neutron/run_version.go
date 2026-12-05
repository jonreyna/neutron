package main

import (
	"flag"
	"fmt"
	"runtime"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// runVersion parses flags for "neutron version" and prints the build version,
// Proton x-pm-appversion header, crypto writer format, and Go toolchain.
func runVersion(args []string, proc *process) error {

	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(proc.stderr)

	if err := fs.Parse(args); err != nil {
		return errorUsage(fmt.Errorf("parse version flags: %w", err))
	}

	if fs.NArg() > 0 {
		return errorUsage(fmt.Errorf("version: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	_, err := fmt.Fprintf(
		proc.stdout,
		"%s\napp-version: %s\ncrypto-model: %s (writer format %d)\ngo: %s (%s/%s)\n",
		toolVersion(),
		api.DefaultAppVersion(),
		cryptomodel.CurrentModelID,
		cryptomodel.CurrentWriterFormatVersion,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
	)
	if err != nil {
		return fmt.Errorf("write version output: %w", err)
	}

	return nil
}
