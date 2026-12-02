package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// freshnessSamples is how many messages the freshness test writes, as
// the plan's layer 6 asks.
const freshnessSamples = 10000

// testFreshness writes many messages and checks that no session key and
// no v2 SEIPD salt repeats (rows 3 and 4 of the failure-mode catalog).
func testFreshness(t *testing.T, impl Interface) {

	t.Helper()

	key := throwawayKey(t)
	keys := make(map[string]bool, freshnessSamples)
	salts := make(map[string]bool, freshnessSamples)

	for i := range freshnessSamples {
		message, err := impl.Encrypt(&Encryption{Recipient: key, AEAD: true})
		if err != nil {
			t.Fatalf("Encrypt() error = %v", err)
		}

		sk, err := impl.DecryptSessionKey(key, nil, pkesksOfBinary(t, message))
		if err != nil {
			t.Fatalf("DecryptSessionKey() error = %v", err)
		}

		salt := seipdOf(t, message).Salt
		if keys[string(sk.Key)] || salts[string(salt)] {
			t.Fatalf("message %d repeats a session key or salt", i)
		}

		keys[string(sk.Key)], salts[string(salt)] = true, true
	}
}

// pkesksOfBinary returns the PKESK packets of a binary message.
func pkesksOfBinary(tb testing.TB, message []byte) []byte {

	tb.Helper()

	var out []byte

	for _, p := range parsePackets(tb, message) {
		if p.Tag() == packet.TagPKESK {
			var err error
			if out, err = packet.Append(out, p); err != nil {
				tb.Fatal(err)
			}
		}
	}

	return out
}

// seipdOf returns the SEIPD packet of a binary message.
func seipdOf(tb testing.TB, message []byte) *packet.SEIPD {

	tb.Helper()

	for _, p := range parsePackets(tb, message) {
		if s, ok := p.(*packet.SEIPD); ok {
			return s
		}
	}

	tb.Fatal("message has no SEIPD packet")

	return nil
}

// parsePackets parses binary packets, failing the test on an error.
func parsePackets(tb testing.TB, data []byte) []packet.Interface {

	tb.Helper()

	packets, err := packet.Parse(data)
	if err != nil {
		tb.Fatalf("packet.Parse() error = %v", err)
	}

	return packets
}
