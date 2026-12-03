package main

import "github.com/jonreyna/neutron/internal/drive/nodes"

// restoreFolder pairs a remote folder with the local directory it restores
// into.
type restoreFolder struct {
	// node is the remote folder.
	node *nodes.Node
	// path is the local directory, already created.
	path string
}
