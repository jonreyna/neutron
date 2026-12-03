package main

import (
	"fmt"
	"io"
)

// usageText is the help that neutron help prints.
const usageText = `Usage: neutron <command> [flags]

Back up, sync and restore a home directory to Proton Drive.

Commands:
  login      sign in and store the session for a profile
  probe      check that uploads round-trip in a scratch folder
  sync       upload changes from a local folder (the backup)
  watch      keep a folder in sync as it changes
  status     show what a running watch is doing
  restore    download a folder, or the state snapshot
  verify     re-download files and check their SHA-1
  repair     rewrite files from known-bad writers
  manifest   inspect the local manifest store
  help       show this help

login, probe, sync, restore, verify, repair and manifest are implemented; watch and status aren't yet.
Run neutron <command> -h for a command's flags.
`

// writeUsage writes [usageText] to w.
func writeUsage(w io.Writer) error {

	if _, err := io.WriteString(w, usageText); err != nil {
		return fmt.Errorf("write usage: %w", err)
	}

	return nil
}
