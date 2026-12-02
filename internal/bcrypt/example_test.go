package bcrypt_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/bcrypt"
)

// ExampleHash hashes a password with a Proton $2y$10$ setting.
func ExampleHash() {

	hash, err := bcrypt.Hash([]byte("test!!!"), []byte("$2y$10$PTTsDBs/mlLnSk6VmtFghe"))
	if err != nil {
		panic(err)
	}

	fmt.Println(string(hash))
	// Output:
	// $2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy
}

// ExampleCompare verifies a matching and a non-matching password against a
// bcrypt hash.
func ExampleCompare() {

	hash := []byte("$2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy")

	fmt.Println(bcrypt.Compare(hash, []byte("test!!!")))
	fmt.Println(bcrypt.Compare(hash, []byte("wrong")))
	// Output:
	// <nil>
	// mismatch
}

// ExampleEncodeBase64 encodes a 16-byte raw salt with bcrypt's alphabet.
func ExampleEncodeBase64() {

	salt := []byte{101, 201, 101, 75, 19, 227, 199, 20, 239, 236, 133, 32, 30, 109, 243, 30}
	fmt.Println(bcrypt.EncodeBase64(salt))
	// Output:
	// XajjQvNhvvRt5GSeFk1xFe
}
