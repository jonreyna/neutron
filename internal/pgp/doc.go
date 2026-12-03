// Package pgp is the OpenPGP subset Proton Drive needs: keys, keyrings,
// messages, session keys and signatures, built on the packet layer and
// the primitives in the packages beside it.
//
// # Keys
//
// [ReadKey] and [ReadKeyring] parse transferable public and secret keys,
// armored or binary, and verify their self-signatures. A [Key] is a
// primary [KeyComponent], its [KeyIdentity] User IDs and its subkeys.
// Each component records what its newest valid self-signature says: its
// [KeyFlags], expiration and revocation. [Key.Unlock] returns a copy
// whose secret parts are decrypted with a passphrase. [GenerateNodeKey]
// makes a Drive node key: a v4 EdDSALegacy primary key with a
// Curve25519Legacy ECDH subkey, self-signed and locked with iterated and
// salted S2K.
//
// # Messages
//
// [Encrypt] writes a message: one PKESK per recipient and a SEIPD packet,
// v1 (CFB with an MDC, after v3 PKESKs) or v2 (AES-GCM, after v6 PKESKs)
// depending on the [SessionKey]. It can sign the data inline and
// compress it. [Decrypt] reads one with a [Keyring] or a session key and
// checks any inline signature. [EncryptSessionKey] and
// [DecryptSessionKey] handle the session key alone, which is how Drive
// stores a file's content key apart from its blocks.
//
// # Signatures
//
// [SignDetached] makes a detached binary or text signature,
// [VerifyDetached] checks one, and [VerifyCleartext] checks a cleartext
// signed message, which is how Proton signs its SRP modulus.
//
// # Scope and errors
//
// Only v4 EdDSALegacy and Curve25519Legacy ECDH keys are used for
// encryption and signing. v4 RSA keys (2,048 to 8,192 bits) are read
// only: they decrypt session keys and verify signatures, with package
// pkcs1, because older Proton accounts have an RSA account key that
// encrypts and signs their address key tokens; nothing here encrypts to
// or signs with one. Other keys parse, and decryption tries any matching
// component, but every operation that needs an unsupported
// algorithm, cipher, mode or S2K returns [ErrUnsupported]. Malformed
// input returns [ErrMalformed], a failed integrity check [ErrIntegrity],
// a signature that doesn't verify [ErrBadSignature], and a wrong
// passphrase [ErrBadPassphrase]. Every function that writes returns
// binary packets; package armor armors them.
//
// Randomness comes only from the [io.Reader] a caller passes, which
// should be [crypto/rand.Reader]. Times come from the caller too, so
// tests are deterministic.
package pgp
