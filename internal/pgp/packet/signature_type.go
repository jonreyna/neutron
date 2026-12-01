package packet

import "fmt"

// SignatureType is a Signature Type ID (RFC 9580 §5.2.1).
type SignatureType uint8

// The SignatureType values this package knows.
const (
	// SignatureBinary signs a binary document.
	SignatureBinary SignatureType = 0
	// SignatureText signs a canonical text document.
	SignatureText SignatureType = 1
	// SignatureStandalone signs only its own subpackets.
	SignatureStandalone SignatureType = 2
	// SignatureGenericCertification certifies a User ID without saying how well.
	SignatureGenericCertification SignatureType = 16
	// SignaturePersonaCertification certifies a User ID without checking it.
	SignaturePersonaCertification SignatureType = 17
	// SignatureCasualCertification certifies a User ID after a casual check.
	SignatureCasualCertification SignatureType = 18
	// SignaturePositiveCertification certifies a User ID after a careful check.
	SignaturePositiveCertification SignatureType = 19
	// SignatureSubkeyBinding binds a subkey to its primary key.
	SignatureSubkeyBinding SignatureType = 24
	// SignaturePrimaryKeyBinding is a signing subkey's back-signature on
	// its primary key.
	SignaturePrimaryKeyBinding SignatureType = 25
	// SignatureDirectKey is made directly over a key.
	SignatureDirectKey SignatureType = 31
	// SignatureKeyRevocation revokes a primary key.
	SignatureKeyRevocation SignatureType = 32
	// SignatureSubkeyRevocation revokes a subkey binding.
	SignatureSubkeyRevocation SignatureType = 40
	// SignatureCertificationRevocation revokes a certification.
	SignatureCertificationRevocation SignatureType = 48
	// SignatureTimestamp is a timestamp signature.
	SignatureTimestamp SignatureType = 64
	// SignatureThirdPartyConfirmation confirms another signature.
	SignatureThirdPartyConfirmation SignatureType = 80
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (s SignatureType) String() string {

	switch s {
	case SignatureBinary:
		return "Binary"
	case SignatureText:
		return "Text"
	case SignatureStandalone:
		return "Standalone"
	case SignatureGenericCertification:
		return "GenericCertification"
	case SignaturePersonaCertification:
		return "PersonaCertification"
	case SignatureCasualCertification:
		return "CasualCertification"
	case SignaturePositiveCertification:
		return "PositiveCertification"
	case SignatureSubkeyBinding:
		return "SubkeyBinding"
	case SignaturePrimaryKeyBinding:
		return "PrimaryKeyBinding"
	case SignatureDirectKey:
		return "DirectKey"
	case SignatureKeyRevocation:
		return "KeyRevocation"
	case SignatureSubkeyRevocation:
		return "SubkeyRevocation"
	case SignatureCertificationRevocation:
		return "CertificationRevocation"
	case SignatureTimestamp:
		return "Timestamp"
	case SignatureThirdPartyConfirmation:
		return "ThirdPartyConfirmation"
	default:
		return fmt.Sprintf("SignatureType(%d)", uint8(s))
	}
}
