package store

// journalReq is one command sent to the background journal writer loop.
type journalReq struct {
	// frame is an encoded CRC-32C journal frame to append (nil for sync/stop).
	frame []byte
	// sync, when non-nil, requests a flush + fsync and receives the result.
	sync chan error
	// stop tells the writer loop to flush, fsync and exit.
	stop bool
}
