package api

// CheckHashesRequest is the request body for
// POST /drive/v2/volumes/{volumeID}/links/{linkID}/checkAvailableHashes.
type CheckHashesRequest struct {
	// Hashes lists the hex HMAC-SHA256 name hashes to check under the
	// parent folder.
	Hashes []string `json:"Hashes"`
	// ClientUID optionally filters pending drafts owned by the listed
	// client UIDs.
	ClientUID []string `json:"ClientUID,omitempty"`
}
