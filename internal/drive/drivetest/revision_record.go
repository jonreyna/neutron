package drivetest

import "github.com/jonreyna/neutron/internal/drive/api"

// revisionRecord stores the in-memory state of one file revision.
type revisionRecord struct {
	// id is the revision identifier.
	id string
	// state is draft, active, or obsolete.
	state api.RevisionState
	// createTime is the Unix creation timestamp in seconds.
	createTime int64
	// verificationCode is the 32-byte block verifier challenge for this
	// revision.
	verificationCode [32]byte
	// blocks maps 1-based block index to its blockRecord.
	blocks map[int]*blockRecord
	// seipdVersion records the SEIPD version observed in this revision's
	// blocks (1 or 2, or 0 for an empty revision).
	seipdVersion uint8
	// manifestSignature is the committed armored manifest signature.
	manifestSignature string
	// signatureEmail is the committed signing email address.
	signatureEmail string
	// xattr is the committed armored XAttr message.
	xattr string
	// checksumVerified records the committed ChecksumVerified flag.
	checksumVerified bool
	// encryptedSize is the sum of uploaded block lengths.
	encryptedSize int64
}
