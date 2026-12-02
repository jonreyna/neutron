package armor_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/armor"
)

// ExampleDecode decodes the armored key from RFC 9580 Appendix A.1.
func ExampleDecode() {

	const text = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEU/NfCxYJKwYBBAHaRw8BAQdAPwmJlL3ZFu1AUxl5NOSofIBzOhKA1i+AEJku
Q+47JAY=
-----END PGP PUBLIC KEY BLOCK-----
`

	b, err := armor.Decode([]byte(text))
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s, %d octets, starting %X\n", b.Type, len(b.Data), b.Data[:2])
	// Output: PGP PUBLIC KEY BLOCK, 53 octets, starting C633
}

// ExampleEncode armors data with a header and a CRC24 line.
func ExampleEncode() {

	out, err := armor.Encode(&armor.Block{
		Type:     armor.TypeMessage,
		Headers:  []armor.Header{{Key: "Comment", Value: "example"}},
		Data:     []byte("hi"),
		Checksum: true,
	})
	if err != nil {
		panic(err)
	}

	fmt.Print(string(out))
	// Output:
	// -----BEGIN PGP MESSAGE-----
	// Comment: example
	//
	// aGk=
	// =Um4c
	// -----END PGP MESSAGE-----
}
