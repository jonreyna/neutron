package account_test

import (
	"encoding/json"
	"fmt"

	"github.com/jonreyna/neutron/internal/drive/account"
)

// ExampleDisclosure shows the required third-party notice displayed before
// prompting for Proton credentials.
func ExampleDisclosure() {

	fmt.Println(account.Disclosure)
	// Output:
	// This is a third-party application not officially supported by Proton.
}

// ExampleSession_Validate demonstrates round-tripping a Session through
// JSON and validating that its required fields are present.
func ExampleSession_Validate() {

	raw := `{"uid":"uid-1","access_token":"tok-1","refresh_token":"ref-1","key_passphrase":"c2FsdGVkLXBhc3M="}`

	var sess account.Session
	if err := json.Unmarshal([]byte(raw), &sess); err != nil {
		panic(err)
	}

	fmt.Println(sess.UID, sess.Validate() == nil)
	// Output:
	// uid-1 true
}
