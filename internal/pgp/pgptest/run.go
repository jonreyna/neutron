package pgptest

import "testing"

// Run runs every OpenPGP vector and property test against impl, each as
// a parallel subtest.
func Run(t *testing.T, impl Interface) {

	t.Helper()

	tests := []struct {
		name string
		run  func(*testing.T, Interface)
	}{
		{name: "seipd vectors", run: testSEIPDVectors},
		{name: "ecdh vectors", run: testECDHVectors},
		{name: "eddsa-legacy vectors", run: testEdDSAVectors},
		{name: "detached vectors", run: testDetachedVectors},
		{name: "key vectors", run: testKeyVectors},
		{name: "decrypt vectors", run: testDecryptVectors},
		{name: "cleartext vectors", run: testCleartextVectors},
		{name: "round trips at block boundaries", run: testRoundTrips},
		{name: "session keys and salts are fresh", run: testFreshness},
		{name: "a flipped bit fails integrity", run: testBitFlips},
		{name: "detached signatures", run: testSignatures},
		{name: "inline signatures", run: testInlineSignatures},
		{name: "session keys alone", run: testSessionKeys},
		{name: "node keys", run: testNodeKeys},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()
			tc.run(t, impl)
		})
	}
}
