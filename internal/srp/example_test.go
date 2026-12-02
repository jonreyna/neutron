package srp_test

import (
	"encoding/base64"
	"fmt"

	"github.com/jonreyna/neutron/internal/srp"
)

// ExampleKeyPassphrase derives the 31-byte key passphrase from a password
// and its 16-byte key salt.
func ExampleKeyPassphrase() {

	salt, err := base64.StdEncoding.DecodeString("RVVuFDuBonNpUm8XovHijg==")
	if err != nil {
		panic(err)
	}

	passphrase, err := srp.KeyPassphrase([]byte("test!!!"), salt)
	if err != nil {
		panic(err)
	}

	fmt.Println(string(passphrase))
	// Output:
	// NSiK/lSwtJsrBLLDK3kZYI7193nInqy
}

// ExampleMailboxPassword derives the 60-byte bcrypt mailbox password hash
// from a password and its 16-byte salt.
func ExampleMailboxPassword() {

	salt, err := base64.StdEncoding.DecodeString("RVVuFDuBonNpUm8XovHijg==")
	if err != nil {
		panic(err)
	}

	hashed, err := srp.MailboxPassword([]byte("test!!!"), salt)
	if err != nil {
		panic(err)
	}

	fmt.Println(string(hashed))
	// Output:
	// $2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy
}
