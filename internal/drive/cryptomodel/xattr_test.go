package cryptomodel_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// TestDecodeXAttrBlockSizes verifies canonical, legacy zero-entry, and
// malformed BlockSizes inputs.
func TestDecodeXAttrBlockSizes(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name           string
		raw            string
		wantBlockSizes []int64
		wantErr        error
	}{
		{
			name:           "canonical empty file",
			raw:            `{"Common":{"Size":0,"BlockSizes":[]}}`,
			wantBlockSizes: []int64{},
		},
		{
			name:           "legacy empty file with zero block size",
			raw:            `{"Common":{"Size":0,"BlockSizes":[0]}}`,
			wantBlockSizes: []int64{},
		},
		{
			name:           "legacy zero block size without size field",
			raw:            `{"Common":{"BlockSizes":[0]}}`,
			wantBlockSizes: []int64{},
		},
		{
			name:           "legacy exact block multiple with trailing zero",
			raw:            `{"Common":{"Size":4194304,"BlockSizes":[4194304,0]}}`,
			wantBlockSizes: []int64{4194304},
		},
		{
			name:           "legacy exact block multiple with leading zero",
			raw:            `{"Common":{"Size":4194304,"BlockSizes":[0,4194304]}}`,
			wantBlockSizes: []int64{4194304},
		},
		{
			name:           "positive block sizes",
			raw:            `{"Common":{"Size":5000000,"BlockSizes":[4194304,805696]}}`,
			wantBlockSizes: []int64{4194304, 805696},
		},
		{
			name:    "negative block size",
			raw:     `{"Common":{"Size":0,"BlockSizes":[-1]}}`,
			wantErr: cryptomodel.ErrMalformedXAttr,
		},
		{
			name:    "negative block size after positive block",
			raw:     `{"Common":{"Size":4194304,"BlockSizes":[4194304,-5]}}`,
			wantErr: cryptomodel.ErrMalformedXAttr,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			got, err := cryptomodel.DecodeXAttr([]byte(test.raw))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("DecodeXAttr(%s) error = %v, want %v", test.raw, err, test.wantErr)
			}

			if test.wantErr != nil {
				return
			}

			if got.BlockSizes == nil {
				t.Fatalf("DecodeXAttr(%s) BlockSizes = nil, want non-nil slice", test.raw)
			}

			if !slices.Equal(got.BlockSizes, test.wantBlockSizes) {
				t.Fatalf("DecodeXAttr(%s) BlockSizes = %v, want %v", test.raw, got.BlockSizes, test.wantBlockSizes)
			}
		})
	}
}

// TestEncodeXAttrRejectsZeroBlockSize verifies that EncodeXAttr never emits
// legacy zero entries in BlockSizes.
func TestEncodeXAttrRejectsZeroBlockSize(t *testing.T) {

	t.Parallel()

	// Single scenario: confirm strict encoding rejects zero block sizes even
	// though DecodeXAttr strips legacy zero entries.
	_, err := cryptomodel.EncodeXAttr(&cryptomodel.XAttr{
		HasSize:    true,
		Size:       0,
		BlockSizes: []int64{0},
	})
	if !errors.Is(err, cryptomodel.ErrMalformedXAttr) {
		t.Fatalf("EncodeXAttr(zero block size) error = %v, want %v", err, cryptomodel.ErrMalformedXAttr)
	}
}
