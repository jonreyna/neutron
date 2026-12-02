package nodes

import "github.com/jonreyna/neutron/internal/drive/api"

// hashScanResult carries the outcome of scanning one page of folder children
// for a wire NameHash match.
type hashScanResult struct {
	// node holds the matched child when found is true.
	node Node
	// found reports whether a child matched the target hash and name.
	found bool
	// fallback collects active non-matching links for decrypted-name fallback.
	fallback []api.LinkDetails
}
