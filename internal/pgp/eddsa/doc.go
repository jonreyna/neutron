// Package eddsa implements OpenPGP's EdDSALegacy signatures over
// Ed25519Legacy (public key algorithm 22, RFC 9580 §5.2.3.3 and §5.5.5.5):
// the signatures of Proton's v4 address and node keys.
//
// EdDSALegacy signs the hash digest of the signed data, not the data
// itself, and stores the signature's R and S halves as two MPIs, a
// [Signature]. MPIs drop leading zero octets, so R or S can be shorter
// than 32 octets on the wire; [Sign] produces MPIs in that minimal form
// and [Verify] pads them back. [GenerateKey] makes a new [Key] in the
// wire forms.
//
// Wire forms: a public point is 0x40 followed by the 32-octet Ed25519
// public key. A secret key is the 32-octet seed of RFC 8032 as an MPI
// magnitude, which may also have lost leading zero octets.
package eddsa
