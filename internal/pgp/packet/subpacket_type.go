package packet

import "fmt"

// SubpacketType is a Signature Subpacket Type ID (RFC 9580 §5.2.3.7),
// without the critical bit.
type SubpacketType uint8

// The SubpacketType values this package knows.
const (
	// SubpacketCreationTime is the signature creation time.
	SubpacketCreationTime SubpacketType = 2
	// SubpacketExpirationTime is the signature expiration time.
	SubpacketExpirationTime SubpacketType = 3
	// SubpacketExportableCertification marks a certification exportable or not.
	SubpacketExportableCertification SubpacketType = 4
	// SubpacketTrustSignature is a trust signature.
	SubpacketTrustSignature SubpacketType = 5
	// SubpacketRegularExpression limits a trust signature by regular expression.
	SubpacketRegularExpression SubpacketType = 6
	// SubpacketRevocable marks a signature revocable or not.
	SubpacketRevocable SubpacketType = 7
	// SubpacketKeyExpirationTime is the key expiration time.
	SubpacketKeyExpirationTime SubpacketType = 9
	// SubpacketPreferredCiphers lists preferred ciphers for v1 SEIPD.
	SubpacketPreferredCiphers SubpacketType = 11
	// SubpacketRevocationKey names a designated revoker (deprecated).
	SubpacketRevocationKey SubpacketType = 12
	// SubpacketIssuerKeyID is the issuer's Key ID.
	SubpacketIssuerKeyID SubpacketType = 16
	// SubpacketNotationData is a notation.
	SubpacketNotationData SubpacketType = 20
	// SubpacketPreferredHashes lists preferred hash algorithms.
	SubpacketPreferredHashes SubpacketType = 21
	// SubpacketPreferredCompression lists preferred compression algorithms.
	SubpacketPreferredCompression SubpacketType = 22
	// SubpacketKeyServerPreferences holds key server preferences.
	SubpacketKeyServerPreferences SubpacketType = 23
	// SubpacketPreferredKeyServer names a preferred key server.
	SubpacketPreferredKeyServer SubpacketType = 24
	// SubpacketPrimaryUserID marks the primary User ID.
	SubpacketPrimaryUserID SubpacketType = 25
	// SubpacketPolicyURI is a policy URI.
	SubpacketPolicyURI SubpacketType = 26
	// SubpacketKeyFlags holds the key flags.
	SubpacketKeyFlags SubpacketType = 27
	// SubpacketSignersUserID names the signer's User ID.
	SubpacketSignersUserID SubpacketType = 28
	// SubpacketReasonForRevocation gives the reason for a revocation.
	SubpacketReasonForRevocation SubpacketType = 29
	// SubpacketFeatures lists supported features.
	SubpacketFeatures SubpacketType = 30
	// SubpacketSignatureTarget names the signature a signature refers to.
	SubpacketSignatureTarget SubpacketType = 31
	// SubpacketEmbeddedSignature holds an embedded signature.
	SubpacketEmbeddedSignature SubpacketType = 32
	// SubpacketIssuerFingerprint is the issuer's fingerprint.
	SubpacketIssuerFingerprint SubpacketType = 33
	// SubpacketIntendedRecipient is an intended recipient's fingerprint.
	SubpacketIntendedRecipient SubpacketType = 35
	// SubpacketPreferredAEADCiphersuites lists preferred AEAD ciphersuites
	// for v2 SEIPD.
	SubpacketPreferredAEADCiphersuites SubpacketType = 39
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (s SubpacketType) String() string {

	switch s {
	case SubpacketCreationTime:
		return "Signature Creation Time"
	case SubpacketExpirationTime:
		return "Signature Expiration Time"
	case SubpacketExportableCertification:
		return "Exportable Certification"
	case SubpacketTrustSignature:
		return "Trust Signature"
	case SubpacketRegularExpression:
		return "Regular Expression"
	case SubpacketRevocable:
		return "Revocable"
	case SubpacketKeyExpirationTime:
		return "Key Expiration Time"
	case SubpacketPreferredCiphers:
		return "Preferred Symmetric Ciphers for v1 SEIPD"
	case SubpacketRevocationKey:
		return "Revocation Key"
	case SubpacketIssuerKeyID:
		return "Issuer Key ID"
	case SubpacketNotationData:
		return "Notation Data"
	case SubpacketPreferredHashes:
		return "Preferred Hash Algorithms"
	case SubpacketPreferredCompression:
		return "Preferred Compression Algorithms"
	case SubpacketKeyServerPreferences:
		return "Key Server Preferences"
	case SubpacketPreferredKeyServer:
		return "Preferred Key Server"
	case SubpacketPrimaryUserID:
		return "Primary User ID"
	case SubpacketPolicyURI:
		return "Policy URI"
	case SubpacketKeyFlags:
		return "Key Flags"
	case SubpacketSignersUserID:
		return "Signer's User ID"
	case SubpacketReasonForRevocation:
		return "Reason for Revocation"
	case SubpacketFeatures:
		return "Features"
	case SubpacketSignatureTarget:
		return "Signature Target"
	case SubpacketEmbeddedSignature:
		return "Embedded Signature"
	case SubpacketIssuerFingerprint:
		return "Issuer Fingerprint"
	case SubpacketIntendedRecipient:
		return "Intended Recipient Fingerprint"
	case SubpacketPreferredAEADCiphersuites:
		return "Preferred AEAD Ciphersuites"
	default:
		return fmt.Sprintf("SubpacketType(%d)", uint8(s))
	}
}
