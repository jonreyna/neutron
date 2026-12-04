// Package pkcs1 implements the read side of OpenPGP's RSA (public key
// algorithm 1, RFC 9580 §5.1.3 and §5.2.3.1), which older Proton
// accounts use for the account key that encrypts and signs their address
// key tokens.
//
// [ParsePublic] checks a key's n and e, [ParsePrivate] checks its secret
// fields (d, p, q and u) against them, [Decrypt] decrypts an RSA PKESK's
// field with PKCS #1 v1.5 padding, and [Verify] checks a PKCS #1 v1.5
// signature. Nothing here encrypts or signs: neutron only ever writes
// Curve25519 keys and messages.
//
// Keys from 2,048 to 8,192 bits are accepted. Smaller keys are too weak to
// trust a signature from, and larger ones would only cost CPU.
//
// PKCS #1 v1.5 decryption can leak whether the padding was valid, which an
// attacker who can submit many chosen ciphertexts and watch the results
// can turn into a decryption oracle. neutron decrypts only the tokens
// Proton stores for the user's own keys, reports any failure the same
// way, and never retries, so it offers no such oracle.
package pkcs1
