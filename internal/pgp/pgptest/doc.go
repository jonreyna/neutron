// Package pgptest is the harness every OpenPGP implementation in this
// module must pass: [Run] runs each OpenPGP vector under
// testdata/vectors and the property tests of the plan's layer 6 (round
// trips at block boundaries, fresh session keys and salts, bit flips,
// signature round trips) against an [Interface].
//
// The interface speaks in bytes, keys and messages armored or binary, so
// a rewrite, a port or Proton's next crypto model can sit behind it
// unchanged. Errors are matched with [errors.Is] against package pgp's
// sentinels, whose texts are the error names the vectors use
// ("unsupported", "integrity", "bad signature" and so on).
package pgptest
