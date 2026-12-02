// Package vectortest loads the shared test vectors under testdata/vectors
// for the tests of any package (see testdata/vectors/README.md).
//
// [Load] returns every [Vector] of one kind, found by walking up from the
// test's directory to the module root. [Vector.Decode] unpacks a vector's
// inputs and expected values into the structs a test declares for that
// kind, rejecting unknown fields so a misspelled field fails loudly.
// [Hex] decodes the hex strings vectors use for binary data.
package vectortest
