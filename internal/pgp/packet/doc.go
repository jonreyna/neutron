// Package packet reads and writes OpenPGP packets (RFC 9580 §4 and §5):
// header framing in both the OpenPGP and legacy formats, Partial Body
// Lengths, and the packet types Proton Drive uses.
//
// [Parse] splits data into packets, each an [Interface]; [Append],
// [AppendFormat] and [AppendPartial] serialize them. AppendFormat writes
// a Literal Data or SEIPD body in place after its header, so megabytes of
// data are copied once. Writers that produce a body themselves, such as
// an encrypted one, start it with [AppendHeader]. Every packet type
// round-trips: parsing what Append wrote gives back an equal value, and a
// parsed packet serializes to its original body.
//
// This is the wire layer only. It checks structure, not cryptography: it
// keeps algorithm-specific fields as octets ([KeyMaterial] and
// [Signature.MPIs] split them), and it doesn't decrypt, decompress or
// verify anything. Package pgp builds keys and messages on top of it.
//
// The scope follows the OpenPGP table in the plan: v4 and v6 keys and
// signatures, PKESK v3 and v6, SEIPD v1 and v2, compressed, literal, User
// ID, marker and padding packets. Other known tags (SKESK, SED, Trust,
// User Attribute) and unknown tags become [Opaque] packets; a caller must
// reject an unknown critical tag (below 40). Valid data outside the scope,
// such as a v5 key, returns [ErrUnsupported]; broken data returns
// [ErrMalformed].
//
// Parsed packets alias the input slice, so callers must not modify it
// while the packets are in use. [Dump] prints packets for debugging, in a
// layout close to sq packet dump.
package packet
