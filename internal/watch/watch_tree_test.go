package watch

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestWatchTreeAddOneClassifiesAddWatchErrors checks that a directory gone
// before its watch is added is neither logged nor listed as unwatched, while
// the watch limit and other failures are, each with its own message.
func TestWatchTreeAddOneClassifiesAddWatchErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name          string
		err           error
		wantUnwatched bool
		wantLog       string
	}{
		{name: "renamed away (ENOENT)", err: syscall.ENOENT},
		{name: "replaced by a file (ENOTDIR)", err: syscall.ENOTDIR},
		{name: "watch limit (ENOSPC)", err: syscall.ENOSPC, wantUnwatched: true, wantLog: "reached inotify watch limit"},
		{name: "permission denied (EACCES)", err: syscall.EACCES, wantUnwatched: true, wantLog: "failed to watch directory"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			source := t.TempDir()
			stub := &watcherStub{errs: map[string]error{filepath.Join(source, ".stage1"): tc.err}}

			var logs bytes.Buffer
			wt := newWatchTree(source, stub, nil, 0, slog.New(slog.NewTextHandler(&logs, nil)))

			if wt.addOne(t.Context(), ".stage1") {
				t.Fatal("addOne(.stage1) = true, want false")
			}

			if got := slices.Contains(wt.unwatchedSubtrees(), ".stage1"); got != tc.wantUnwatched {
				t.Fatalf("unwatched contains .stage1 = %v, want %v", got, tc.wantUnwatched)
			}

			if tc.wantLog == "" && logs.Len() != 0 {
				t.Fatalf("log = %q, want nothing", logs.String())
			}

			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("log = %q, want it to contain %q", logs.String(), tc.wantLog)
			}
		})
	}
}
