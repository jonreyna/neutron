package packet

import "fmt"

// SEIPD is a Symmetrically Encrypted and Integrity Protected Data packet
// (RFC 9580 §5.13), version 1 (CFB with an MDC) or 2 (chunked AEAD).
type SEIPD struct {
	// Version is the packet version, 1 or 2.
	Version uint8
	// Cipher is the v2 cipher. In v1 the cipher comes from the session
	// key.
	Cipher CipherAlgorithm
	// AEAD is the v2 AEAD mode.
	AEAD AEADAlgorithm
	// ChunkSize is the v2 coded chunk size: each chunk holds
	// 2^(ChunkSize+6) octets of plaintext.
	ChunkSize uint8
	// Salt is the v2 32-octet salt. It is nil in v1.
	Salt []byte
	// Data is the ciphertext: in v1 the CFB data with its encrypted MDC,
	// and in v2 the chunks with their tags and the final tag.
	Data []byte
}

// seipdSaltSize is the size of a v2 SEIPD salt.
const seipdSaltSize = 32

// parseSEIPD parses a SEIPD packet body.
func parseSEIPD(body []byte) (*SEIPD, error) {

	c := newCursor(body)
	s := &SEIPD{Version: c.u8("version")}

	switch s.Version {
	case version1:
	case version2:
		s.Cipher = CipherAlgorithm(c.u8("cipher"))
		s.AEAD = AEADAlgorithm(c.u8("AEAD mode"))
		s.ChunkSize = c.u8("chunk size")
		s.Salt = c.bytes(seipdSaltSize, "salt")
	default:
		return nil, fmt.Errorf("%w: SEIPD version %d", ErrUnsupported, s.Version)
	}

	s.Data = c.rest()

	if err := c.done("SEIPD"); err != nil {
		return nil, err
	}

	return s, nil
}

// Tag returns [TagSEIPD].
func (*SEIPD) Tag() Tag { return TagSEIPD }

// AppendBody appends the packet body to b.
func (s *SEIPD) AppendBody(b []byte) ([]byte, error) {

	switch s.Version {
	case version1:
		b = append(b, version1)
	case version2:
		if len(s.Salt) != seipdSaltSize {
			return nil, fmt.Errorf("%w: SEIPD salt of %d octets", ErrMalformed, len(s.Salt))
		}

		b = append(b, version2, byte(s.Cipher), byte(s.AEAD), s.ChunkSize)
		b = append(b, s.Salt...)
	default:
		return nil, fmt.Errorf("%w: SEIPD version %d", ErrUnsupported, s.Version)
	}

	return append(b, s.Data...), nil
}
