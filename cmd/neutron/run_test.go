package main

import (
	"bytes"
	"errors"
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
		{
			name:     "a planned command is not implemented",
			args:     []string{"watch", "--profile", "work"},
			wantErr:  errNotImplemented,
			wantCode: exitFailed,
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
