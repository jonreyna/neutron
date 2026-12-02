package cryptomodeltest

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// tailBlockSize is the final partial block byte length in the 18,000-block
// XAttr test.
const tailBlockSize = 12345

// testXAttr checks failure-mode row 9: ZLIB compression inside encrypted
// XAttr, 18,000-block XAttr staying under 65,535 characters, empty files,
// missing ModificationTime (rclone#10467), and pre-2025 Windows block size
// sorting.
func testXAttr(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	fileNode, _ := newFileKeyAndContentKey(t, impl, fx)
	mtime := time.Date(2026, time.December, 2, 10, 30, 45, 0, time.UTC)

	testXAttrEmptyFile(t, impl, fx, fileNode.Key, mtime)
	testXAttr18000Blocks(t, impl, fx, fileNode.Key, mtime)
	testXAttrMissingMtimeAndLegacySort(t)
}

// testXAttrEmptyFile checks empty-file XAttr encoding (Size 0, empty
// BlockSizes array, EmptyFileSHA1) and verifies PGP compression is present.
func testXAttrEmptyFile(
	t *testing.T,
	impl cryptomodel.Interface,
	fx throwawayFixture,
	fileKey *pgp.Key,
	mtime time.Time,
) {

	t.Helper()

	armored, err := impl.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    mtime,
			HasModificationTime: true,
			Size:                0,
			HasSize:             true,
			BlockSizes:          []int64{},
			SHA1:                cryptomodel.EmptyFileSHA1,
		},
		NodeKey:    fileKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptXAttr(empty): %v", err)
	}

	assertArmoredNonAEAD(t, armored)
	assertArmoredMessageCompressed(t, armored, fileKey)

	dec, err := impl.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: armored,
		NodeKey:      fileKey,
		VerifyKeys:   fx.addressKR,
	})
	if err != nil || dec.VerifyErr != nil {
		t.Fatalf("DecryptXAttr(empty): err=%v verify=%v", err, dec)
	}

	if !strings.Contains(string(dec.RawJSON), `"BlockSizes":[]`) {
		t.Fatalf("empty file XAttr JSON %s missing empty BlockSizes array", dec.RawJSON)
	}

	if !dec.XAttr.HasSize || dec.XAttr.Size != 0 || dec.XAttr.SHA1 != cryptomodel.EmptyFileSHA1 {
		t.Fatalf("decoded empty XAttr = %+v", dec.XAttr)
	}

	if !dec.XAttr.HasModificationTime || !dec.XAttr.ModificationTime.Equal(mtime) {
		t.Fatalf("decoded mtime = %v, want %v", dec.XAttr.ModificationTime, mtime)
	}
}

// testXAttr18000Blocks verifies that a 75 GB (18,000-block) file's
// compressed XAttr stays strictly under Proton's 65,535-character limit
// and round-trips every block size cleanly.
func testXAttr18000Blocks(
	t *testing.T,
	impl cryptomodel.Interface,
	fx throwawayFixture,
	fileKey *pgp.Key,
	mtime time.Time,
) {

	t.Helper()

	sizes := make([]int64, largeBlockCount)
	for i := range largeBlockCount - 1 {
		sizes[i] = fourMiB
	}

	sizes[largeBlockCount-1] = tailBlockSize

	armored, err := impl.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    mtime,
			HasModificationTime: true,
			Size:                int64(largeBlockCount-1)*fourMiB + tailBlockSize,
			HasSize:             true,
			BlockSizes:          sizes,
			SHA1:                cryptomodel.EmptyFileSHA1,
		},
		NodeKey:    fileKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptXAttr(18000 blocks): %v", err)
	}

	if len(armored) > cryptomodel.MaxXAttrChars {
		t.Fatalf("18,000-block XAttr length = %d, exceeds %d", len(armored), cryptomodel.MaxXAttrChars)
	}

	dec, err := impl.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: armored,
		NodeKey:      fileKey,
		VerifyKeys:   fx.addressKR,
	})
	if err != nil {
		t.Fatalf("DecryptXAttr(18000 blocks): %v", err)
	}

	if !slices.Equal(dec.XAttr.BlockSizes, sizes) {
		t.Fatalf("18,000-block sizes mismatch: got %d blocks", len(dec.XAttr.BlockSizes))
	}
}

// testXAttrMissingMtimeAndLegacySort verifies tolerant decoding of
// rclone#10467-style XAttr without ModificationTime and pre-2025 Windows
// unsorted BlockSizes.
func testXAttrMissingMtimeAndLegacySort(t *testing.T) {

	t.Helper()

	raw := []byte(`{"Common":{"Size":5000000,"BlockSizes":[805696,4194304],"Digests":{"SHA1":"AABBCC"}}}`)
	parsed, err := cryptomodel.DecodeXAttr(raw)
	if err != nil {
		t.Fatalf("DecodeXAttr(no mtime): %v", err)
	}

	if parsed.HasModificationTime {
		t.Fatal("HasModificationTime = true when ModificationTime absent")
	}

	if parsed.SHA1 != "aabbcc" {
		t.Fatalf("SHA1 = %q, want lowercase aabbcc", parsed.SHA1)
	}

	cryptomodel.SortLegacyBlockSizes(&parsed)
	want := []int64{fourMiB, 805696}
	if !slices.Equal(parsed.BlockSizes, want) {
		t.Fatalf("SortLegacyBlockSizes = %v, want %v", parsed.BlockSizes, want)
	}
}

// assertArmoredMessageCompressed decrypts the SEIPDv1 layer directly and
// checks that its inner payload is a Compressed Data packet.
func assertArmoredMessageCompressed(t *testing.T, armored string, key *pgp.Key) {

	t.Helper()

	pkesk, seipd := parseArmoredPKESKAndSEIPD(t, armored)

	rawPKESK, err := packet.Append(nil, pkesk)
	if err != nil {
		t.Fatalf("packet.Append(pkesk): %v", err)
	}

	sk, err := pgp.DecryptSessionKey(&pgp.Keyring{Keys: []*pgp.Key{key}}, rawPKESK)
	if err != nil {
		t.Fatalf("DecryptSessionKey(xattr): %v", err)
	}

	plain, err := cfb.Open(sk.Cipher, sk.Key, seipd.Data)
	if err != nil {
		t.Fatalf("cfb.Open(xattr): %v", err)
	}

	inner, err := packet.Parse(plain)
	if err != nil || len(inner) != 1 {
		t.Fatalf("parse inner xattr packets: len=%d err=%v", len(inner), err)
	}

	if _, ok := inner[0].(*packet.Compressed); !ok {
		t.Fatalf("inner xattr packet is %T, want *packet.Compressed", inner[0])
	}
}

// parseArmoredPKESKAndSEIPD decodes an armored v1 message into its PKESK
// and SEIPD packets.
func parseArmoredPKESKAndSEIPD(t *testing.T, armored string) (*packet.PKESK, *packet.SEIPD) {

	t.Helper()

	blk, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}

	pkts, err := packet.Parse(blk.Data)
	if err != nil || len(pkts) != 2 {
		t.Fatalf("parse packets: len=%d err=%v", len(pkts), err)
	}

	pkesk, ok := pkts[0].(*packet.PKESK)
	if !ok {
		t.Fatalf("packet 0 is %T, want *packet.PKESK", pkts[0])
	}

	seipd, ok := pkts[1].(*packet.SEIPD)
	if !ok || seipd.Version != seipdVersion1 {
		t.Fatalf("packet 1 is %v, want SEIPD v1", pkts[1])
	}

	return pkesk, seipd
}
