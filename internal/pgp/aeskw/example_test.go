package aeskw_test

import (
	"encoding/hex"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
)

// ExampleWrap wraps 128 bits of key data with a 128-bit KEK, the first
// sample of RFC 3394 §4.
func ExampleWrap() {

	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F")
	data, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF")

	wrapped, err := aeskw.Wrap(kek, data)
	if err != nil {
		panic(err)
	}

	fmt.Printf("%X\n", wrapped)
	// Output: 1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5
}
