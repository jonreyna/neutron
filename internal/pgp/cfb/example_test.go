package cfb_test

import (
	"crypto/rand"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ExampleSeal encrypts a Literal Data packet as a v1 SEIPD body and opens
// it again.
func ExampleSeal() {

	key := make([]byte, packet.CipherAES256.KeySize())
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}

	literal, err := packet.Append(nil, &packet.Literal{Format: 'b', Data: []byte("hello")})
	if err != nil {
		panic(err)
	}

	sealed, err := cfb.Seal(rand.Reader, packet.CipherAES256, key, literal)
	if err != nil {
		panic(err)
	}

	opened, err := cfb.Open(packet.CipherAES256, key, sealed)
	if err != nil {
		panic(err)
	}

	packets, err := packet.Parse(opened)
	if err != nil {
		panic(err)
	}

	if lit, ok := packets[0].(*packet.Literal); ok {
		fmt.Printf("%d octets sealed; opened %s\n", len(sealed), lit.Data)
	}
	// Output: 53 octets sealed; opened hello
}
