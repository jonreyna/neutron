package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// signedData returns what a signature of type t over data hashes before
// its trailer: data itself for a binary signature, and data with CR LF
// line endings for a text signature. Other types don't sign data, so it
// returns [ErrUnsupported] for them.
func signedData(t packet.SignatureType, data []byte) ([]byte, error) {

	switch t {
	case packet.SignatureBinary:
		return data, nil
	case packet.SignatureText:
		return canonicalText(data), nil
	case packet.SignatureStandalone, packet.SignatureGenericCertification, packet.SignaturePersonaCertification,
		packet.SignatureCasualCertification, packet.SignaturePositiveCertification, packet.SignatureSubkeyBinding,
		packet.SignaturePrimaryKeyBinding, packet.SignatureDirectKey, packet.SignatureKeyRevocation,
		packet.SignatureSubkeyRevocation, packet.SignatureCertificationRevocation, packet.SignatureTimestamp,
		packet.SignatureThirdPartyConfirmation:
		return nil, fmt.Errorf("%w: %s signature over data", ErrUnsupported, t)
	default:
		return nil, fmt.Errorf("%w: %s signature over data", ErrUnsupported, t)
	}
}
