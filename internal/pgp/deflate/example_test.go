package deflate_test

import (
	"bytes"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ExampleDecompress compresses data with ZLIB and decompresses it under a
// limit.
func ExampleDecompress() {

	data := bytes.Repeat([]byte("Modification time "), 10)

	packed, err := deflate.Compress(packet.CompressionZLIB, data)
	if err != nil {
		panic(err)
	}

	got, err := deflate.Decompress(packet.CompressionZLIB, packed, 1<<20)
	if err != nil {
		panic(err)
	}

	fmt.Println(len(data), "octets;", len(packed) < len(data), bytes.Equal(got, data))
	// Output: 180 octets; true true
}
