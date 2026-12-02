package main

import (
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// captureContext bundles the shared API client, crypto model, volume ID,
// and signing/verification key material used during "neutron debug capture".
type captureContext struct {
	// client talks to Proton's authenticated Drive API.
	client *api.Client
	// model decrypts Proton Drive metadata and content blocks.
	model cryptomodel.Interface
	// volumeID is the throwaway account's primary Drive volume ID.
	volumeID string
	// verifyKR holds the throwaway address keyring for signature checks.
	verifyKR *pgp.Keyring
	// signerPubArmored is the armored throwaway address public key.
	signerPubArmored string
	// opts holds the parsed CLI options.
	opts *captureOptions
}
