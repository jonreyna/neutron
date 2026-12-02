package main

import "github.com/jonreyna/neutron/internal/drive/cryptomodel"

// captureVector is the text-only vector.json format written by
// "neutron debug capture" and read by vectortest and cryptomodeltest.
type captureVector struct {
	// ID names the vector and matches its folder name.
	ID string `json:"id"`
	// Source records the Proton Drive client label that uploaded the file.
	Source string `json:"source"`
	// Description summarizes the captured file vector.
	Description string `json:"description"`
	// Kind is always "proton-golden".
	Kind string `json:"kind"`
	// Inputs holds the throwaway keys and encrypted Proton Drive payloads.
	Inputs cryptomodel.GoldenFileInputs `json:"inputs"`
	// Expected holds the decrypted file metadata and packet versions.
	Expected cryptomodel.GoldenFileExpected `json:"expected"`
}
