package pgp

import (
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/aead"
	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// maxDecompressed caps what a message's Compressed Data packet may
// expand to, so a small message can't exhaust memory. Drive blocks hold
// at most 4 MiB.
const maxDecompressed = 64 << 20

// ErrIntegrity reports encrypted data that fails its integrity check: a
// v1 SEIPD packet's MDC, a v2 SEIPD packet's AEAD tags, or a session key
// that doesn't unwrap. No plaintext is ever returned with it.
var ErrIntegrity = errors.New("integrity")

// Decrypt decrypts a message, armored or binary, as d says, and checks
// any inline signature, reporting the result in [Message.Verification].
// It returns [ErrIntegrity] if the encrypted data was changed,
// [ErrKeyNotFound] if no PKESK is for a key in d.Keys, [ErrUnsupported]
// for a mode or packet this package doesn't implement, such as OCB or a
// password-encrypted message, and [ErrMalformed] for a message that
// isn't well formed.
func Decrypt(message []byte, d *Decryption) (*Message, error) {

	data, err := unarmor(message)
	if err != nil {
		return nil, err
	}

	packets, err := packet.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}

	pkesks, seipd, err := splitEncrypted(packets)
	if err != nil {
		return nil, err
	}

	sk, err := d.sessionKey(pkesks, seipd)
	if err != nil {
		return nil, err
	}

	plain, sk, err := openSEIPD(seipd, sk)
	if err != nil {
		return nil, err
	}

	msg, err := readContents(plain)
	if err != nil {
		return nil, err
	}

	msg.SessionKey = sk
	msg.Verification = verifyMessage(d.Verifiers, msg)

	return msg, nil
}

// splitEncrypted returns an encrypted message's PKESKs and its SEIPD
// packet, which must come last.
func splitEncrypted(packets []packet.Interface) ([]*packet.PKESK, *packet.SEIPD, error) {

	var (
		pkesks []*packet.PKESK
		seipd  *packet.SEIPD
	)

	for _, p := range packets {
		if seipd != nil {
			return nil, nil, fmt.Errorf("%w: %s packet after the encrypted data", ErrMalformed, p.Tag())
		}

		if s, ok := p.(*packet.SEIPD); ok {
			seipd = s

			continue
		}

		var err error
		if pkesks, err = addESK(pkesks, p); err != nil {
			return nil, nil, err
		}
	}

	if seipd == nil {
		return nil, nil, fmt.Errorf("%w: no SEIPD packet", ErrMalformed)
	}

	return pkesks, seipd, nil
}

// addESK appends p to pkesks if it is a PKESK packet, skips the packets
// that may stand before the encrypted data, and rejects the rest.
func addESK(pkesks []*packet.PKESK, p packet.Interface) ([]*packet.PKESK, error) {

	switch p := p.(type) {
	case *packet.PKESK:
		return append(pkesks, p), nil
	case *packet.Marker, *packet.Padding:
		return pkesks, nil
	case *packet.Opaque:
		return pkesks, checkOpaqueESK(p)
	case *packet.PublicKey, *packet.SecretKey, *packet.Signature, *packet.OnePassSignature, *packet.Literal,
		*packet.Compressed, *packet.UserID, *packet.SEIPD:
		return nil, fmt.Errorf("%w: %s packet in an encrypted message", ErrMalformed, p.Tag())
	default:
		return nil, fmt.Errorf("%w: %s packet in an encrypted message", ErrMalformed, p.Tag())
	}
}

// checkOpaqueESK accepts a password-encrypted session key, which a
// message may carry beside PKESKs, and rejects the unprotected SED
// packet and anything else.
func checkOpaqueESK(p *packet.Opaque) error {

	if p.PacketTag == packet.TagSKESK {
		return nil
	}

	if p.PacketTag == packet.TagSED {
		return fmt.Errorf("%w: SED packet without integrity protection", ErrUnsupported)
	}

	return fmt.Errorf("%w: %s packet in an encrypted message", ErrMalformed, p.PacketTag)
}

// openSEIPD decrypts p with sk and checks its integrity. It returns the
// inner packets and the session key with the packet's own cipher and
// mode, since a v6 PKESK carries neither.
func openSEIPD(p *packet.SEIPD, sk *SessionKey) ([]byte, *SessionKey, error) {

	actual := &SessionKey{Cipher: sk.Cipher, AEAD: noAEAD, Key: sk.Key}

	var (
		plain []byte
		err   error
	)

	if p.Version == seipdV1 {
		plain, err = cfb.Open(sk.Cipher, sk.Key, p.Data)
	} else {
		actual.Cipher, actual.AEAD = p.Cipher, p.AEAD
		plain, err = aead.Open(p, sk.Key)
	}

	if errors.Is(err, cfb.ErrIntegrity) || errors.Is(err, aead.ErrIntegrity) {
		return nil, nil, fmt.Errorf("%w: SEIPD v%d: %w", ErrIntegrity, p.Version, err)
	}

	if err != nil {
		return nil, nil, fmt.Errorf("SEIPD v%d: %w", p.Version, err)
	}

	return plain, actual, nil
}

// readContents parses the decrypted packets: the literal data, perhaps
// compressed, perhaps with inline signatures.
func readContents(plain []byte) (*Message, error) {

	packets, err := packet.Parse(plain)
	if err != nil {
		return nil, fmt.Errorf("read decrypted packets: %w", err)
	}

	comp := packet.CompressionUncompressed
	if len(packets) == 1 {
		if c, ok := packets[0].(*packet.Compressed); ok {
			comp = c.Algorithm
			if packets, err = decompress(c); err != nil {
				return nil, err
			}
		}
	}

	msg, err := splitSigned(packets)
	if err != nil {
		return nil, err
	}

	msg.Compression = comp

	return msg, nil
}

// decompress returns the packets inside c.
func decompress(c *packet.Compressed) ([]packet.Interface, error) {

	data, err := deflate.Decompress(c.Algorithm, c.Data, maxDecompressed)
	if err != nil {
		return nil, fmt.Errorf("decompress message: %w", err)
	}

	packets, err := packet.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read decompressed packets: %w", err)
	}

	return packets, nil
}

// splitSigned reads a literal message (RFC 9580 §10.3): one Literal Data
// packet, with One-Pass Signature packets before it and as many
// Signature packets after it, or Signature packets before it.
func splitSigned(packets []packet.Interface) (*Message, error) {

	msg := &Message{}

	var ops int

	for _, p := range packets {
		n, err := msg.add(p)
		if err != nil {
			return nil, err
		}

		ops += n
	}

	if msg.Literal == nil {
		return nil, fmt.Errorf("%w: no Literal Data packet", ErrMalformed)
	}

	if ops > 0 && ops != len(msg.Signatures) {
		return nil, fmt.Errorf("%w: %d one-pass signatures and %d signatures", ErrMalformed, ops, len(msg.Signatures))
	}

	return msg, nil
}

// verifyMessage checks msg's inline signatures with kr.
func verifyMessage(kr *Keyring, msg *Message) error {

	if len(msg.Signatures) == 0 {
		return ErrUnsigned
	}

	if err := checkKeyring(kr, "verification"); err != nil {
		return err
	}

	return verifyData(kr, msg.Signatures, msg.Literal.Data)
}
