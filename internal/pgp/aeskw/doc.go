// Package aeskw implements the AES Key Wrap algorithm of RFC 3394 with its
// default initial value, which OpenPGP's ECDH uses to protect a session
// key (RFC 9580 §11.5).
//
// [Wrap] encrypts key data, a multiple of 8 octets and at least 16, under
// a key encryption key of 16, 24 or 32 octets; [Unwrap] reverses it and
// returns [ErrIntegrity] when the integrity check fails. Neither pads:
// padding the session key to 8 octets is the caller's job.
package aeskw
