package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// keyGroupState groups a packet sequence into transferable keys (RFC
// 9580 §10.1): each primary key starts a key, and each signature belongs
// to the key, User ID or subkey before it.
type keyGroupState struct {
	// keys are the keys so far; the last one is being read.
	keys []*Key
	// sigs is where the next signature goes, or nil before the first key.
	sigs *[]*packet.Signature
}

// add places one packet.
func (s *keyGroupState) add(p packet.Interface) error {

	switch p := p.(type) {
	case *packet.PublicKey:
		return s.addKey(p, nil)
	case *packet.SecretKey:
		return s.addKey(&p.Public, p)
	case *packet.UserID:
		return s.addIdentity(p)
	case *packet.Signature:
		return s.addSignature(p)
	case *packet.Opaque:
		return s.addOpaque(p)
	case *packet.Marker, *packet.Padding:
		return nil
	case *packet.OnePassSignature, *packet.PKESK, *packet.SEIPD, *packet.Literal, *packet.Compressed:
		return fmt.Errorf("%w: %s packet in a key", ErrMalformed, p.Tag())
	default:
		return fmt.Errorf("%w: %s packet in a key", ErrMalformed, p.Tag())
	}
}

// addKey starts a key at a primary key packet, or a subkey of the
// current key at a subkey packet. sec is nil for a public key packet. An
// unprotected secret key is ready to use at once.
func (s *keyGroupState) addKey(pub *packet.PublicKey, sec *packet.SecretKey) error {

	c, err := newKeyComponent(pub, sec)
	if err != nil {
		return err
	}

	if sec != nil && sec.Usage == packet.S2KUsageNone {
		if c, err = c.unlock(nil); err != nil {
			return err
		}
	}

	if !pub.Subkey {
		s.keys = append(s.keys, &Key{Primary: c})
		s.sigs = &c.Signatures

		return nil
	}

	if len(s.keys) == 0 {
		return fmt.Errorf("%w: subkey before a primary key", ErrMalformed)
	}

	k := s.keys[len(s.keys)-1]
	k.Subkeys = append(k.Subkeys, c)
	s.sigs = &c.Signatures

	return nil
}

// addIdentity adds a User ID to the current key.
func (s *keyGroupState) addIdentity(uid *packet.UserID) error {

	if len(s.keys) == 0 {
		return fmt.Errorf("%w: User ID before a primary key", ErrMalformed)
	}

	k := s.keys[len(s.keys)-1]
	id := &KeyIdentity{UserID: uid}
	k.Identities = append(k.Identities, id)
	s.sigs = &id.Signatures

	return nil
}

// addSignature adds a signature to whatever it follows.
func (s *keyGroupState) addSignature(sig *packet.Signature) error {

	if s.sigs == nil {
		return fmt.Errorf("%w: signature before a primary key", ErrMalformed)
	}

	*s.sigs = append(*s.sigs, sig)

	return nil
}

// addOpaque skips Trust packets, and User Attribute packets with the
// signatures that follow them, which this package doesn't use.
func (s *keyGroupState) addOpaque(p *packet.Opaque) error {

	if p.PacketTag == packet.TagTrust {
		return nil
	}

	if p.PacketTag != packet.TagUserAttribute {
		return fmt.Errorf("%w: %s packet in a key", ErrMalformed, p.PacketTag)
	}

	if len(s.keys) == 0 {
		return fmt.Errorf("%w: User Attribute before a primary key", ErrMalformed)
	}

	s.sigs = new([]*packet.Signature)

	return nil
}
