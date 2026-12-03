package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// testLogKeyPath is the attribute key the logger test writes.
const testLogKeyPath = "path"

// TestDiagnosticLoggerWritesInfoAndAboveToStderr checks which levels reach
// stderr, so a watch run under systemd keeps its warnings in the journal.
func TestDiagnosticLoggerWritesInfoAndAboveToStderr(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name  string
		level slog.Level
		want  bool
	}{
		{name: "debug is dropped", level: slog.LevelDebug, want: false},
		{name: "info is written", level: slog.LevelInfo, want: true},
		{name: "warn is written", level: slog.LevelWarn, want: true},
		{name: "error is written", level: slog.LevelError, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var stderr bytes.Buffer
			proc := &process{stderr: &stderr}
			proc.diagnosticLogger().Log(t.Context(), tc.level, "failed remote move", slog.String(testLogKeyPath, "a/b.txt"))

			got := stderr.String()
			if written := strings.Contains(got, "failed remote move") && strings.Contains(got, "path=a/b.txt"); written != tc.want {
				t.Fatalf("stderr = %q, want written=%v", got, tc.want)
			}
		})
	}
}
