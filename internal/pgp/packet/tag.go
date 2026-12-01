package packet

import "fmt"

// Tag is a Packet Type ID (RFC 9580 §5). Tags 0 to 39 are critical: a
// parser that meets an unknown one must reject the message. Tags 40 to 59
// are non-critical and may be skipped.
type Tag uint8

// The Tag values this package knows.
const (
	// TagReserved is reserved and never valid.
	TagReserved Tag = 0
	// TagPKESK is a Public Key Encrypted Session Key packet.
	TagPKESK Tag = 1
	// TagSignature is a Signature packet.
	TagSignature Tag = 2
	// TagSKESK is a Symmetric Key Encrypted Session Key packet.
	TagSKESK Tag = 3
	// TagOnePassSignature is a One-Pass Signature packet.
	TagOnePassSignature Tag = 4
	// TagSecretKey is a Secret Key packet.
	TagSecretKey Tag = 5
	// TagPublicKey is a Public Key packet.
	TagPublicKey Tag = 6
	// TagSecretSubkey is a Secret Subkey packet.
	TagSecretSubkey Tag = 7
	// TagCompressed is a Compressed Data packet.
	TagCompressed Tag = 8
	// TagSED is a Symmetrically Encrypted Data packet (deprecated).
	TagSED Tag = 9
	// TagMarker is a Marker packet.
	TagMarker Tag = 10
	// TagLiteral is a Literal Data packet.
	TagLiteral Tag = 11
	// TagTrust is a Trust packet.
	TagTrust Tag = 12
	// TagUserID is a User ID packet.
	TagUserID Tag = 13
	// TagPublicSubkey is a Public Subkey packet.
	TagPublicSubkey Tag = 14
	// TagUserAttribute is a User Attribute packet.
	TagUserAttribute Tag = 17
	// TagSEIPD is a Symmetrically Encrypted and Integrity Protected Data packet.
	TagSEIPD Tag = 18
	// TagPadding is a Padding packet.
	TagPadding Tag = 21
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (t Tag) String() string {

	switch t {
	case TagReserved:
		return "Reserved"
	case TagPKESK:
		return "PKESK"
	case TagSignature:
		return "Signature"
	case TagSKESK:
		return "SKESK"
	case TagOnePassSignature:
		return "One-Pass Signature"
	case TagSecretKey:
		return "Secret Key"
	case TagPublicKey:
		return "Public Key"
	case TagSecretSubkey:
		return "Secret Subkey"
	case TagCompressed:
		return "Compressed Data"
	case TagSED:
		return "SED"
	case TagMarker:
		return "Marker"
	case TagLiteral:
		return "Literal Data"
	case TagTrust:
		return "Trust"
	case TagUserID:
		return "User ID"
	case TagPublicSubkey:
		return "Public Subkey"
	case TagUserAttribute:
		return "User Attribute"
	case TagSEIPD:
		return "SEIPD"
	case TagPadding:
		return "Padding"
	default:
		return fmt.Sprintf("Tag(%d)", uint8(t))
	}
}

// isData reports whether packets with the tag may use Partial Body
// Lengths (RFC 9580 §4.2.1.4): literal, compressed and encrypted data.
func (t Tag) isData() bool {

	switch t {
	case TagCompressed, TagSED, TagLiteral, TagSEIPD:
		return true
	case TagReserved, TagPKESK, TagSignature, TagSKESK, TagOnePassSignature,
		TagSecretKey, TagPublicKey, TagSecretSubkey, TagMarker, TagTrust,
		TagUserID, TagPublicSubkey, TagUserAttribute, TagPadding:
		return false
	default:
		return false
	}
}
