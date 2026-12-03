package cryptomodeltest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// Run executes every Drive crypto property, packet-structure, failure-mode,
// and golden-vector test against impl as parallel subtests.
func Run(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	tests := []struct {
		name string
		run  func(*testing.T, cryptomodel.Interface)
	}{
		{name: "identity and quirks", run: testIdentityAndQuirks},
		{name: "node keys and packet flags", run: testNodeKeysAndFlags},
		{name: "content keys and revision format matching", run: testContentKeysAndRevisions},
		{name: "names validation and lookup hashes", run: testNamesAndHashes},
		{name: "blocks boundaries and bit flips", run: testBlocksAndBoundaries},
		{name: "verifier token under 32 bytes", run: testVerifierToken},
		{name: "xattr compression and 18000 blocks", run: testXAttr},
		{name: "manifest signature and digest order", run: testManifest},
		{name: "detached signatures are binary", run: testSignatureTypes},
		{name: "freshness of keys and session keys", run: testFreshness},
		{name: "move and rename re-encryption", run: testMoveAndRename},
		{name: "golden vectors", run: testGoldenVectors},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()
			tc.run(t, impl)
		})
	}
}
