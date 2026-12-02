package api

// AvailableHashesResponse is the response from
// POST /drive/v2/volumes/{volumeID}/links/{linkID}/checkAvailableHashes.
type AvailableHashesResponse struct {
	// AvailableHashes lists the queried hashes not currently in use.
	AvailableHashes []string `json:"AvailableHashes"`
	// PendingHashes lists hashes currently held by uncommitted drafts.
	PendingHashes []PendingHash `json:"PendingHashes"`
}
