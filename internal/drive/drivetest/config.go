package drivetest

import "github.com/jonreyna/neutron/internal/pgp"

// Config configures a fake Drive [Server]. Zero fields use sensible
// defaults with strict validation enabled.
type Config struct {
	// DisableStrict turns off strict-mode cryptographic and protocol
	// checks. By default strict mode is on.
	DisableStrict bool
	// VerifierKeyring is an optional keyring used in strict mode to verify
	// detached ManifestSignature values with [pgp.VerifyDetached]. When
	// nil, strict mode still parses and validates OpenPGP signature armor
	// and packet structure.
	VerifierKeyring *pgp.Keyring
	// VolumeID is the default main volume identifier (defaults to "vol-1").
	VolumeID string
	// ShareID is the default root share identifier (defaults to "share-1").
	ShareID string
	// RootLinkID is the default root folder link ID (defaults to "root-1").
	RootLinkID string
	// MaxSpace is the reported volume quota in bytes (defaults to 10 GiB).
	MaxSpace int64
	// DriveRequirements is sent as x-pm-drive-requirements on responses
	// when non-empty.
	DriveRequirements string
	// PageSize sets the maximum links returned per ListChildren page
	// (defaults to 100).
	PageSize int
}
