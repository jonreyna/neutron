package cryptomodel_test

import (
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/testutil"
)

// TestEncryptXAttrAllocs bounds what EncryptXAttr allocates per file.
// Before the compressor pool it allocated about 1 MB, nearly all of it a
// new DEFLATE compressor's state.
//
//nolint:paralleltest // testutil.AllocatedBytes reads the process-wide allocation counter
func TestEncryptXAttrAllocs(t *testing.T) {

	if testutil.RaceEnabled {
		t.Skip("the race detector changes what allocates")
	}

	f := newBlockFixture(t, cryptomodel.New(nil))
	in := newXAttrInput(f)

	got := testutil.AllocatedBytes(20, func() {
		if _, err := f.model.EncryptXAttr(in); err != nil {
			t.Fatal(err)
		}
	})

	// The bound leaves room for one compressor lost to the garbage
	// collector emptying the pool.
	const limit = 256 << 10
	if got > limit {
		t.Errorf("EncryptXAttr() allocated %d bytes, want at most %d", got, limit)
	}
}

// BenchmarkModel_EncryptXAttr measures the fixed per-file cost of
// encrypting a file's XAttr.
func BenchmarkModel_EncryptXAttr(b *testing.B) {

	f := newBlockFixture(b, cryptomodel.New(nil))
	in := newXAttrInput(f)

	b.ReportAllocs()

	for b.Loop() {
		if _, err := f.model.EncryptXAttr(in); err != nil {
			b.Fatal(err)
		}
	}
}

// newXAttrInput returns the XAttr of a two-block 5 MiB file, encrypted to
// f's node key and signed by its address key.
func newXAttrInput(f *blockFixture) *cryptomodel.EncryptXAttrInput {

	return &cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    time.Date(2026, time.December, 2, 15, 0, 0, 0, time.UTC),
			HasModificationTime: true,
			Size:                5 << 20,
			HasSize:             true,
			BlockSizes:          []int64{4 << 20, 1 << 20},
			SHA1:                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		},
		NodeKey:    f.nodeKey,
		SigningKey: f.signingKey,
	}
}
