package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/watch"
)

// runStatus reads a profile's watch status.json and prints its current state,
// counters, unwatched subtrees, and any paused deletions.
func runStatus(args []string, proc *process) error {

	profileName := profile.DefaultName
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(proc.stderr)
	flags.StringVar(&profileName, "profile", profileName, "profile name")

	if err := flags.Parse(args); err != nil {
		return errorUsage(fmt.Errorf("parse status flags: %w", err))
	}

	if flags.NArg() > 0 {
		return errorUsage(fmt.Errorf("status: %w %q", errUnexpectedArgument, flags.Arg(0)))
	}

	prof, err := profile.New(profileName, proc.getenv)
	if err != nil {
		return errorUsage(err)
	}

	st, err := watch.ReadStatus(prof.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		if _, werr := fmt.Fprintf(proc.stdout, "profile %s: watch has not run yet\n", prof.Name); werr != nil {
			return fmt.Errorf("write status output: %w", werr)
		}

		return nil
	}

	if err != nil {
		return fmt.Errorf("read watch status: %w", err)
	}

	return writeWatchStatus(proc.stdout, prof.Name, &st)
}

// writeWatchStatus formats st as human-readable lines to w.
func writeWatchStatus(w io.Writer, profileName string, st *watch.Status) error {

	name := st.Profile
	if name == "" {
		name = profileName
	}

	lines := []string{
		"profile: " + name,
		fmt.Sprintf("state: %s (pid %d)", st.State, st.PID),
		"source: " + st.Source,
		"dest: " + st.Dest,
		fmt.Sprintf("watched dirs: %d", st.WatchedDirs),
		fmt.Sprintf(
			"activity: %d uploaded, %d moved, %d deleted, %d reconciles",
			st.Uploads,
			st.Moves,
			st.Deletes,
			st.Reconciles,
		),
	}

	if !st.LastReconcile.IsZero() {
		lines = append(lines, "last reconcile: "+st.LastReconcile.UTC().Format(time.RFC3339))
	}

	if len(st.UnwatchedSubtrees) > 0 {
		lines = append(
			lines,
			"unwatched subtrees (reconciled periodically): "+strings.Join(st.UnwatchedSubtrees, ", "),
		)
	}

	lines = appendPausedDeleteLines(lines, name, st)
	if _, err := io.WriteString(w, strings.Join(lines, "\n")+"\n"); err != nil {
		return fmt.Errorf("write status output: %w", err)
	}

	return nil
}

// appendPausedDeleteLines adds paused deletion warnings and recovery guidance
// when st.DeletesPaused is true.
func appendPausedDeleteLines(lines []string, profileName string, st *watch.Status) []string {

	if !st.DeletesPaused {
		return lines
	}

	lines = append(lines, "deletions paused: exceeded --max-delete window")
	for _, p := range st.PausedDeletes {
		lines = append(lines, "  paused delete: "+p)
	}

	lines = append(lines, fmt.Sprintf("run neutron sync --profile %s --delete to apply them", profileName))

	return lines
}
