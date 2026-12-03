package main

import (
	"io"
	"net/http"
	"os"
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
}
