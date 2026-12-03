package main

import (
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pipeline"
)

// syncClients bundles the Drive clients shared across one sync run,
// post-upload --verify-sample checks, and state snapshot uploads.
type syncClients struct {
	// nodes resolves Drive paths and caches decrypted nodes.
	nodes *nodes.Store
	// uploader uploads user files, revisions, and the state snapshot.
	uploader *upload.Client
	// downloader verifies sampled uploads under --verify-sample.
	downloader *download.Client
	// backend adapts nodes, uploader, and events to pipeline.BackendInterface.
	backend *pipeline.DriveBackend
}
