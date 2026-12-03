package events

import (
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Config configures a [Client]. API and Nodes are required.
type Config struct {
	// API sends Proton Drive v2 event requests through the pacing gate.
	API *api.Client
	// Nodes supplies the volume identifier and invalidates cached nodes
	// touched by incoming events.
	Nodes *nodes.Store
	// Logger records past-tense diagnostic events. Defaults to discarding.
	Logger *slog.Logger
}
