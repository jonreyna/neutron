package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Data the signature tests sign.
const (
	// lfData has LF line endings.
	lfData = "a\nb\n"
	// crlfData is lfData with CR LF line endings.
	crlfData = "a\r\nb\r\n"
)

// testSignatures signs data with a throwaway key and checks the detached
// signature, as is and after tampering (row 6 of the failure-mode
// catalog).
func testSignatures(t *testing.T, impl Interface) {

	t.Helper()

	key := throwawayKey(t)

	tests := []struct {
		name     string
		typ      packet.SignatureType
		signed   string
		verified string
		wantErr  string
	}{
		{name: "binary verifies", typ: packet.SignatureBinary, signed: lfData, verified: lfData},
		{name: "text verifies", typ: packet.SignatureText, signed: lfData, verified: lfData},
		{name: "text ignores line endings", typ: packet.SignatureText, signed: lfData, verified: crlfData},
		{
			name:     "binary sees line endings",
			typ:      packet.SignatureBinary,
			signed:   lfData,
			verified: crlfData,
			wantErr:  nameBadSignature,
		},
		{
			name:     "changed data is a bad signature",
			typ:      packet.SignatureBinary,
			signed:   "data",
			verified: "Data",
			wantErr:  nameBadSignature,
		},
		{name: "a key signature type is unsupported", typ: packet.SignatureSubkeyBinding, wantErr: nameUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			sig, err := impl.SignDetached(key, nil, []byte(tc.signed), tc.typ)
			if tc.typ == packet.SignatureSubkeyBinding {
				checkError(t, "SignDetached()", err, tc.wantErr)

				return
			}

			if err != nil {
				t.Fatalf("SignDetached() error = %v", err)
			}

			err = impl.VerifyDetached(key, []byte(tc.verified), sig)
			checkError(t, "VerifyDetached()", err, tc.wantErr)
		})
	}
}
