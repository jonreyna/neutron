package packet_test

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// rfcSampleKey is the v4 Ed25519Legacy public key packet from RFC 9580
// Appendix A.1, framed with a legacy header as the RFC shows it.
const rfcSampleKey = "98330453f35f0b16092b06010401da470f010107403f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406"

// ExampleParse parses a public key packet and prints its fingerprint.
func ExampleParse() {

	data, err := hex.DecodeString(rfcSampleKey)
	if err != nil {
		panic(err)
	}

	packets, err := packet.Parse(data)
	if err != nil {
		panic(err)
	}

	key, ok := packets[0].(*packet.PublicKey)
	if !ok {
		panic("not a public key")
	}

	fp, err := key.Fingerprint()
	if err != nil {
		panic(err)
	}

	fmt.Printf("%s v%d %s %X\n", key.Tag(), key.Version, key.Algorithm, fp)
	// Output: Public Key v4 EdDSALegacy C959BDBAFA32A2F89A153B678CFDE12197965A9A
}

// ExampleAppend serializes a User ID packet with an OpenPGP format
// header.
func ExampleAppend() {

	data, err := packet.Append(nil, &packet.UserID{ID: "Jon <jon@example.com>"})
	if err != nil {
		panic(err)
	}

	fmt.Printf("%X\n", data)
	// Output: CD154A6F6E203C6A6F6E406578616D706C652E636F6D3E
}

// ExampleDump describes a packet the way sq packet dump does.
func ExampleDump() {

	data, err := hex.DecodeString(rfcSampleKey)
	if err != nil {
		panic(err)
	}

	if err := packet.Dump(os.Stdout, data); err != nil {
		panic(err)
	}
	// Output:
	// Public-Key Packet, old CTB, 51 bytes
	//     Version: 4
	//     Creation time: 2014-08-19 14:28:27 UTC
	//     Pk algo: EdDSALegacy
	//     Curve OID: 2B06010401DA470F01
	//     Fingerprint: C959BDBAFA32A2F89A153B678CFDE12197965A9A
	//     KeyID: 8CFDE12197965A9A
}
