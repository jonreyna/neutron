package upload

import "github.com/jonreyna/neutron/internal/drive/api"

// streamOutcome is what a committed streaming upload produced.
type streamOutcome struct {
	// manifest holds the uploaded blocks' digests and sizes.
	manifest *manifest
	// sha1 is the lowercase hex SHA-1 digest of the plaintext.
	sha1 string
	// commit is the commit request that sealed the revision.
	commit *api.CommitRevisionRequest
}
