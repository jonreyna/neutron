package pgptest

import (
	"fmt"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testKeyVectors reads each key vector's key, unlocking it with the
// vector's passphrase, and compares what it says with the vector.
func testKeyVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "key") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()
			checkKeyVector(t, impl, &v)
		})
	}
}

// checkKeyVector runs one key vector.
func checkKeyVector(t *testing.T, impl Interface, v *vectortest.Vector) {

	t.Helper()

	var (
		in struct {
			Key        string  `json:"key"`
			Passphrase *string `json:"passphrase"`
		}
		want struct {
			Primary keyComponentFacts   `json:"primary"`
			UserIDs *[]string           `json:"user_ids"`
			Subkeys []keyComponentFacts `json:"subkeys"`
			Error   string              `json:"error"`
		}
	)

	v.Decode(t, &in, &want)

	var passphrase []byte
	if in.Passphrase != nil {
		passphrase = []byte(*in.Passphrase)
	}

	info, err := impl.ReadKey([]byte(in.Key), passphrase)
	checkError(t, "ReadKey()", err, want.Error)

	if want.Error != "" {
		return
	}

	checkComponent(t, "primary", &info.Primary, &want.Primary)

	if want.UserIDs != nil && !slices.Equal(info.UserIDs, *want.UserIDs) {
		t.Errorf("user IDs = %q, want %q", info.UserIDs, *want.UserIDs)
	}

	if len(info.Subkeys) != len(want.Subkeys) {
		t.Fatalf("%d subkeys, want %d", len(info.Subkeys), len(want.Subkeys))
	}

	for i := range want.Subkeys {
		checkComponent(t, fmt.Sprintf("subkey %d", i), &info.Subkeys[i], &want.Subkeys[i])
	}
}

// checkComponent compares a component's description with a vector's
// facts.
func checkComponent(t *testing.T, what string, got *ComponentInfo, want *keyComponentFacts) {

	t.Helper()

	if fp := fmt.Sprintf("%X", got.Fingerprint); fp != want.Fingerprint {
		t.Errorf("%s fingerprint = %s, want %s", what, fp, want.Fingerprint)
	}

	if got.Version != want.Version || int(got.Algorithm) != want.Algorithm {
		t.Errorf("%s version, algorithm = %d, %d, want %d, %d",
			what, got.Version, got.Algorithm, want.Version, want.Algorithm)
	}

	if want.Valid != nil && got.Valid != *want.Valid {
		t.Errorf("%s valid = %t, want %t", what, got.Valid, *want.Valid)
	}

	if want.Flags != nil && int(got.Flags) != *want.Flags {
		t.Errorf("%s flags = %#x, want %#x", what, got.Flags, *want.Flags)
	}
}
