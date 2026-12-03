package download_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/drive/download"
)

// ExampleAttributes prints a file's decrypted attributes summary.
func ExampleAttributes() {

	attrs := download.Attributes{
		NodeID:  "file-1",
		Size:    1024,
		HasSize: true,
	}
	fmt.Printf("%s: %d bytes\n", attrs.NodeID, attrs.Size)
	// Output:
	// file-1: 1024 bytes
}
