package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

// errUnknownManifestCommand reports an unrecognized "neutron manifest"
// subcommand.
var errUnknownManifestCommand = errors.New("unknown manifest command")

// errMissingManifestArg reports a missing required positional argument on a
// "neutron manifest" subcommand.
var errMissingManifestArg = errors.New("missing manifest argument")

// runManifest inspects a profile's local manifest store via get, ls, dump,
// stats, check, or writers.
func runManifest(args []string, proc *process) error {

	parsed, err := parseManifestArgs(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := profile.New(parsed.profile, proc.getenv)
	if err != nil {
		return errorUsage(err)
	}

	st, err := store.Open(prof.StateDir)
	if err != nil {
		return fmt.Errorf("open manifest store: %w", err)
	}

	runErr := dispatchManifestSubcommand(parsed.subcmd, parsed.rest, st, proc.stdout)
	closeErr := st.Close()
	if runErr != nil {
		return errors.Join(runErr, closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close manifest store: %w", closeErr)
	}

	return nil
}

// parseManifestArgs parses "neutron manifest" allowing --profile either
// before or after the subcommand.
func parseManifestArgs(args []string, stderr io.Writer) (manifestArgs, error) {

	profName := profile.DefaultName

	preFS := flag.NewFlagSet("manifest", flag.ContinueOnError)
	preFS.SetOutput(stderr)
	preFS.StringVar(&profName, "profile", profName, "profile name")
	if err := preFS.Parse(args); err != nil {
		return manifestArgs{}, errorUsage(fmt.Errorf("parse manifest flags: %w", err))
	}

	rem := preFS.Args()
	if len(rem) == 0 {
		return manifestArgs{}, errorUsage(fmt.Errorf(
			"%w: expected get, ls, dump, stats, check, or writers",
			errUnknownManifestCommand,
		))
	}

	subcmd := rem[0]
	postArgs, subProf, err := extractProfileFlag(rem[1:], profName, stderr)
	if err != nil {
		return manifestArgs{}, err
	}

	return manifestArgs{profile: subProf, subcmd: subcmd, rest: postArgs}, nil
}

// extractProfileFlag parses an optional --profile flag appearing anywhere in
// args (before or after positional arguments) and returns the remaining args.
func extractProfileFlag(args []string, defaultProfile string, stderr io.Writer) ([]string, string, error) {

	profName := defaultProfile
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if val, consumed, err := matchProfileFlag(args, i); err != nil {
			return nil, "", err
		} else if consumed > 0 {
			profName = val
			i += consumed - 1

			continue
		}

		if strings.HasPrefix(arg, "-") {
			if err := parseTrailingManifestFlags(args[i:], &profName, stderr); err != nil {
				return nil, "", err
			}

			break
		}

		positional = append(positional, arg)
	}

	return positional, profName, nil
}

// matchProfileFlag inspects args[i] for --profile / -profile forms and
// returns the profile value and number of arguments consumed.
func matchProfileFlag(args []string, i int) (string, int, error) {

	arg := args[i]
	if arg == "--profile" || arg == "-profile" {
		if i+1 >= len(args) {
			return "", 0, errorUsage(fmt.Errorf(
				"manifest: --profile requires a value: %w",
				errMissingManifestArg,
			))
		}

		const separateFlagArgs = 2
		return args[i+1], separateFlagArgs, nil
	}

	if val, ok := strings.CutPrefix(arg, "--profile="); ok {
		return val, 1, nil
	}

	if val, ok := strings.CutPrefix(arg, "-profile="); ok {
		return val, 1, nil
	}

	return "", 0, nil
}

// parseTrailingManifestFlags rejects unknown flags on manifest subcommands.
func parseTrailingManifestFlags(args []string, profName *string, stderr io.Writer) error {

	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(profName, "profile", *profName, "profile name")
	if err := fs.Parse(args); err != nil {
		return errorUsage(fmt.Errorf("parse manifest flags: %w", err))
	}

	return nil
}

// dispatchManifestSubcommand executes one manifest subcommand against st.
func dispatchManifestSubcommand(subcmd string, args []string, st *store.Store, stdout io.Writer) error {

	switch subcmd {
	case "get":
		return manifestGet(args, st, stdout)
	case "ls":
		return manifestLS(args, st, stdout)
	case "dump":
		return manifestDump(args, st, stdout)
	case "stats":
		return manifestStats(args, st, stdout)
	case "check":
		return manifestCheck(args, st, stdout)
	case "writers":
		return manifestWriters(args, st, stdout)
	default:
		return errorUsage(fmt.Errorf("%w %q", errUnknownManifestCommand, subcmd))
	}
}

// manifestGet prints one stored manifest record for PATH.
func manifestGet(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) != 1 {
		return errorUsage(fmt.Errorf("manifest get: %w PATH", errMissingManifestArg))
	}

	mp, err := splitManifestPath(args[0])
	if err != nil {
		return errorUsage(err)
	}

	rec, err := st.Get(mp.dir, mp.name)
	if err != nil {
		return fmt.Errorf("get manifest %q: %w", args[0], err)
	}

	sha := ""
	if rec.HasSHA1 {
		sha = hex.EncodeToString(rec.SHA1[:])
	}

	_, err = fmt.Fprintf(
		stdout,
		"path=%s kind=%s status=%s size=%d node_id=%s writer_id=%d sha1=%s\n",
		args[0],
		rec.Kind,
		rec.Status,
		rec.Size,
		rec.NodeID,
		rec.WriterID,
		sha,
	)
	if err != nil {
		return fmt.Errorf("write manifest record: %w", err)
	}

	return nil
}

// manifestLS lists direct children of DIR (or root when omitted).
func manifestLS(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) > 1 {
		return errorUsage(fmt.Errorf("manifest ls: %w %q", errUnexpectedArgument, args[1]))
	}

	dir := ""
	if len(args) == 1 {
		dir = normalizeManifestDir(args[0])
	}

	for entry, err := range st.Scan(dir) {
		if err != nil {
			return fmt.Errorf("list manifest %q: %w", dir, err)
		}

		_, werr := fmt.Fprintf(
			stdout,
			"%s\t%s\t%d\t%s\t%s\n",
			entry.Record.Kind,
			entry.Record.Status,
			entry.Record.Size,
			entry.Record.NodeID,
			entry.Name,
		)
		if werr != nil {
			return fmt.Errorf("write manifest ls: %w", werr)
		}
	}

	return nil
}

// manifestDump streams every live manifest entry as newline-delimited JSON.
func manifestDump(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) > 0 {
		return errorUsage(fmt.Errorf("manifest dump: %w %q", errUnexpectedArgument, args[0]))
	}

	enc := json.NewEncoder(stdout)
	for entry, err := range st.All() {
		if err != nil {
			return fmt.Errorf("dump manifest: %w", err)
		}

		row := manifestDumpRow{
			Dir:    entry.Dir,
			Name:   entry.Name,
			Record: entry.Record,
		}
		if err = enc.Encode(row); err != nil {
			return fmt.Errorf("encode manifest dump row: %w", err)
		}
	}

	return nil
}

// manifestStats prints summary counts and sizes for st.
func manifestStats(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) > 0 {
		return errorUsage(fmt.Errorf("manifest stats: %w %q", errUnexpectedArgument, args[0]))
	}

	stats := st.Stats()
	_, err := fmt.Fprintf(
		stdout,
		"table_records=%d journal_records=%d journal_bytes=%d dirty_nodes=%d writers=%d\n",
		stats.TableRecords,
		stats.JournalRecords,
		stats.JournalBytes,
		stats.DirtyNodes,
		stats.Writers,
	)
	if err != nil {
		return fmt.Errorf("write manifest stats: %w", err)
	}

	return nil
}

// manifestCheck verifies table, journal, and side-file integrity.
func manifestCheck(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) > 0 {
		return errorUsage(fmt.Errorf("manifest check: %w %q", errUnexpectedArgument, args[0]))
	}

	if err := st.Check(); err != nil {
		return fmt.Errorf("check manifest: %w", err)
	}

	if _, err := io.WriteString(stdout, "checked manifest store: ok\n"); err != nil {
		return fmt.Errorf("write manifest check output: %w", err)
	}

	return nil
}

// manifestWriters prints all registered upload writers in ID order.
func manifestWriters(args []string, st *store.Store, stdout io.Writer) error {

	if len(args) > 0 {
		return errorUsage(fmt.Errorf("manifest writers: %w %q", errUnexpectedArgument, args[0]))
	}

	for _, w := range st.Writers() {
		_, err := fmt.Fprintf(
			stdout,
			"id=%d tool=%s model=%s format=%d external=%t\n",
			w.ID,
			w.Tool,
			w.Model,
			w.Format,
			w.External,
		)
		if err != nil {
			return fmt.Errorf("write manifest writer: %w", err)
		}
	}

	return nil
}

// splitManifestPath splits a slash-separated manifest path into (dir, name).
func splitManifestPath(raw string) (manifestPath, error) {

	cleaned := strings.Trim(raw, "/")
	if cleaned == "" || cleaned == "." {
		return manifestPath{}, fmt.Errorf("manifest path %q: %w", raw, errMissingManifestArg)
	}

	dir, name, found := strings.CutLast(cleaned, "/")
	if !found {
		return manifestPath{name: cleaned}, nil
	}

	return manifestPath{dir: dir, name: name}, nil
}

// normalizeManifestDir converts "." or "/" to the store's root dir "".
func normalizeManifestDir(raw string) string {

	cleaned := strings.Trim(raw, "/")
	if cleaned == "." {
		return ""
	}

	return cleaned
}
