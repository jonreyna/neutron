package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestRun checks what run prints, the error it returns and the exit code
// that error maps to.
func TestRun(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantErr    error
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "help prints the usage", args: []string{"help"}, wantStdout: usageText},
		{name: "-h prints the usage", args: []string{"-h"}, wantStdout: usageText},
		{name: "-help prints the usage", args: []string{"-help"}, wantStdout: usageText},
		{name: "--help prints the usage", args: []string{"--help"}, wantStdout: usageText},
		{
			name:       "no command is a usage error",
			wantErr:    errNoCommand,
			wantCode:   exitUsage,
			wantStderr: usageText,
		},
		{
			name:       "an unknown command is a usage error",
			args:       []string{"upload"},
			wantErr:    errUnknownCommand,
			wantCode:   exitUsage,
			wantStderr: usageText,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), tc.args, &process{stdout: &stdout, stderr: &stderr})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("run() error = %v, want %v", err, tc.wantErr)
			}

			if code := exitCodeOf(err); code != tc.wantCode {
				t.Errorf("exitCodeOf() = %d, want %d", code, tc.wantCode)
			}

			if got := stdout.String(); got != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tc.wantStdout)
			}

			if got := stderr.String(); got != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tc.wantStderr)
			}
		})
	}
}

// TestRunCommandHelpExitsZero checks that a command's -h prints its flags
// to stderr and exits 0, with no error line.
func TestRunCommandHelpExitsZero(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantUsage string
	}{
		{name: "login", args: []string{"login", "-h"}, wantUsage: "Usage of login"},
		{name: "probe", args: []string{"probe", "-h"}, wantUsage: "Usage of probe"},
		{name: "sync", args: []string{"sync", "-h"}, wantUsage: "Usage of sync"},
		{name: "watch", args: []string{"watch", "-h"}, wantUsage: "Usage of watch"},
		{name: "status", args: []string{"status", "-h"}, wantUsage: "Usage of status"},
		{name: "restore", args: []string{"restore", "-h"}, wantUsage: "Usage of restore"},
		{name: "verify", args: []string{"verify", "-h"}, wantUsage: "Usage of verify"},
		{name: "repair", args: []string{"repair", "-h"}, wantUsage: "Usage of repair"},
		{name: "manifest", args: []string{"manifest", "-h"}, wantUsage: "Usage of manifest"},
		{name: "version", args: []string{"version", "-h"}, wantUsage: "Usage of version"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), tc.args, &process{stdout: &stdout, stderr: &stderr, getenv: func(string) string { return "" }})
			if err != nil {
				t.Fatalf("run(%q) error = %v, want nil", tc.args, err)
			}

			if !strings.Contains(stderr.String(), tc.wantUsage) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tc.wantUsage)
			}
		})
	}
}

// TestRunVersion checks that "neutron version" prints the build version,
// x-pm-appversion header, crypto writer format, and Go toolchain, and
// rejects unexpected positional arguments.
func TestRunVersion(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantErr   error
		wantCode  int
		wantLines []string
	}{
		{
			name: "prints version details",
			args: []string{"version"},
			wantLines: []string{
				"neutron@",
				"app-version: external-drive-jonreyna_neutron@",
				"crypto-model: openpgp-v1.5 (writer format 2)",
				"go: go",
			},
		},
		{
			name:     "rejects unexpected argument",
			args:     []string{"version", "extra"},
			wantErr:  errUnexpectedArgument,
			wantCode: exitUsage,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), tc.args, &process{stdout: &stdout, stderr: &stderr})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("run(%q) error = %v, want %v", tc.args, err, tc.wantErr)
			}

			if code := exitCodeOf(err); code != tc.wantCode {
				t.Fatalf("exitCodeOf() = %d, want %d", code, tc.wantCode)
			}

			got := stdout.String()
			for _, want := range tc.wantLines {
				if !strings.Contains(got, want) {
					t.Errorf("version stdout missing %q:\n%s", want, got)
				}
			}
		})
	}
}
