// Package x25519 implements OpenPGP's ECDH over Curve25519Legacy (public
// key algorithm 18 with OID 1.3.6.1.4.1.3029.1.5.1, RFC 9580 §11.5): the
// session key encryption of Proton's v4 address and node keys.
//
// [Encrypt] makes an ephemeral key pair, derives a key encryption key from
// the shared secret with the KDF of RFC 9580 §11.4, and wraps the padded
// session key with AES Key Wrap into a [Ciphertext]; [Decrypt] reverses
// it with the recipient's secret key. [ParseCiphertext] and
// [Ciphertext.AppendFields] convert to and from a PKESK's fields.
// [Params] carries the recipient key's KDF parameters and fingerprint,
// and [ParseParams] reads them from the key. [GenerateKey] makes a new
// [Key] in the wire forms.
//
// Wire forms: a public point is 0x40 followed by the 32-octet native
// u-coordinate. A secret key is the MPI magnitude of the clamped scalar,
// which reverses the octets of RFC 7748's little-endian form.
package x25519
