package cfb

import (
	"crypto/cipher"
	"crypto/subtle"
)

// stream is CFB mode with full block feedback: each keystream block is
// the encryption of the previous ciphertext block, starting from the IV.
type stream struct {
	// block is the keyed block cipher.
	block cipher.Block
	// register holds the previous ciphertext block, filled in as the
	// current block is produced.
	register []byte
	// keystream is the encryption of the register at the start of the
	// current block.
	keystream []byte
	// used counts the keystream octets already consumed.
	used int
	// decrypt says whether the input is ciphertext.
	decrypt bool
}

// NewEncrypter returns a CFB stream that encrypts with block, starting
// from iv, which must be one block long.
func NewEncrypter(block cipher.Block, iv []byte) cipher.Stream { return newStream(block, iv, false) }

// NewDecrypter returns a CFB stream that decrypts with block, starting
// from iv, which must be one block long.
func NewDecrypter(block cipher.Block, iv []byte) cipher.Stream { return newStream(block, iv, true) }

// newStream returns a stream whose first keystream block encrypts iv. A
// short iv is zero-padded; extra octets are ignored.
func newStream(block cipher.Block, iv []byte, decrypt bool) *stream {

	size := block.BlockSize()
	s := &stream{
		block:     block,
		register:  make([]byte, size),
		keystream: make([]byte, size),
		used:      size,
		decrypt:   decrypt,
	}
	copy(s.register, iv)

	return s
}

// XORKeyStream encrypts or decrypts src into dst, which may be the same
// slice. Like every [cipher.Stream], it panics if dst is shorter than
// src.
func (s *stream) XORKeyStream(dst, src []byte) {

	for len(src) > 0 {
		if s.used == len(s.keystream) {
			s.block.Encrypt(s.keystream, s.register)
			s.used = 0
		}

		if s.decrypt {
			copy(s.register[s.used:], src)
		}

		n := subtle.XORBytes(dst, src, s.keystream[s.used:])

		if !s.decrypt {
			copy(s.register[s.used:], dst[:n])
		}

		dst, src = dst[n:], src[n:]
		s.used += n
	}
}
