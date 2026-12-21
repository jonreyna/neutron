package main

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// process is what run takes from the operating system: the standard
// streams and the environment. main fills it from package os, and tests
// fill it with pipes, buffers, and a map.
type process struct {
	// stdin is where prompts read their answers. login reads the password
	// from it with echo off when it's a terminal.
	stdin *os.File
	// stdout receives command output.
	stdout io.Writer
	// stderr receives the usage, prompts, and diagnostics.
	stderr io.Writer
	// getenv looks up an environment variable, returning "" when it's
	// unset.
	getenv func(key string) string
	// transport optionally overrides the HTTP RoundTripper for offline tests.
	transport http.RoundTripper
	// quirks optionally overrides [cryptomodel.KnownQuirks] for tests.
	quirks []cryptomodel.Quirk
	// watchStartupBackoff optionally overrides the initial watch startup retry
	// delay for tests. Zero uses [watchStartupBaseBackoff].
	watchStartupBackoff time.Duration
}

// diagnosticLogger returns the logger for warnings and other diagnostics
// from the sync, watch and repair machinery: text lines on stderr at info
// level and above, so a watch run under systemd lands them in the journal.
func (p *process) diagnosticLogger() *slog.Logger {

	return slog.New(slog.NewTextHandler(p.stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// activeQuirks returns proc.quirks when set, or [cryptomodel.KnownQuirks].
func (p *process) activeQuirks() []cryptomodel.Quirk {

	if p != nil && len(p.quirks) > 0 {
		return p.quirks
	}

	return cryptomodel.KnownQuirks()
}
