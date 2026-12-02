package cryptomodeltest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// verifierByteBase is a deterministic starting byte for verifier test
// ciphertexts.
const verifierByteBase = 0xa0

// testBlocksAndBoundaries checks failure-mode rows 5 and 11: round-trip
// encryption and decryption across size boundaries (0 B, 1 B, 31 B, 32 B,
// 64 KiB, 4 MiB, and multi-block 4 MiB + 1 KiB) and bit-flip integrity
// rejection with no plaintext leaked.
func testBlocksAndBoundaries(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	fileNode, ck := newFileKeyAndContentKey(t, impl, fx)

	code := make([]byte, cryptomodel.VerifierCodeSize)
	if _, err := rand.Read(code); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	sizes := []int{0, 1, 31, 32, 64 << 10, fourMiB}
	for _, size := range sizes {
		checkSingleBlockBoundary(t, impl, &fx, fileNode.Key, ck.SessionKey, code, size)
	}

	testMultiBlockBoundary(t, impl, fx, fileNode.Key, ck.SessionKey)
}

// checkSingleBlockBoundary encrypts, decrypts, hashes, and bit-flip tests
// one block of byte length size.
func checkSingleBlockBoundary(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
	fileKey *pgp.Key,
	contentKey *pgp.SessionKey,
	code []byte,
	size int,
) {

	t.Helper()

	plain := make([]byte, size)
	if _, err := rand.Read(plain); err != nil {
		t.Fatalf("rand.Read(%d): %v", size, err)
	}

	blk, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:        plain,
		NodeKey:          fileKey,
		ContentKey:       contentKey,
		SigningKey:       fx.addressKey,
		VerificationCode: code,
	})
	if err != nil {
		t.Fatalf("EncryptBlock(%d): %v", size, err)
	}

	got, err := impl.DecryptBlock(blk.Ciphertext, contentKey)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptBlock(%d) failed: err=%v", size, err)
	}

	sum := sha256.Sum256(blk.Ciphertext)
	if !bytes.Equal(blk.Digest, sum[:]) || blk.Hash != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Fatalf("block %d digest/hash mismatch", size)
	}

	checkBitFlipRejection(t, impl, blk.Ciphertext, contentKey)
}

// testMultiBlockBoundary encrypts a 4 MiB + 1 KiB file across two blocks
// and verifies round-trip reassembly and manifest signing.
func testMultiBlockBoundary(
	t *testing.T,
	impl cryptomodel.Interface,
	fx throwawayFixture,
	fileKey *pgp.Key,
	contentKey *pgp.SessionKey,
) {

	t.Helper()

	const extraBytes = 1024

	total := make([]byte, fourMiB+extraBytes)
	if _, err := rand.Read(total); err != nil {
		t.Fatalf("rand.Read(multi): %v", err)
	}

	chunks := [][]byte{total[:fourMiB], total[fourMiB:]}
	digests := make([][]byte, 0, len(chunks))

	var reassembled bytes.Buffer
	for i, chunk := range chunks {
		blk, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
			Plaintext:  chunk,
			NodeKey:    fileKey,
			ContentKey: contentKey,
			SigningKey: fx.addressKey,
		})
		if err != nil {
			t.Fatalf("EncryptBlock(chunk %d): %v", i, err)
		}

		plain, err := impl.DecryptBlock(blk.Ciphertext, contentKey)
		if err != nil {
			t.Fatalf("DecryptBlock(chunk %d): %v", i, err)
		}

		reassembled.Write(plain)
		digests = append(digests, blk.Digest)
	}

	if !bytes.Equal(reassembled.Bytes(), total) {
		t.Fatal("multi-block reassembly mismatch")
	}

	manifestSig, err := impl.SignManifest(digests, fx.addressKey)
	if err != nil {
		t.Fatalf("SignManifest(multi): %v", err)
	}

	if err := impl.VerifyManifest(digests, manifestSig, fx.addressKR); err != nil {
		t.Fatalf("VerifyManifest(multi): %v", err)
	}
}

// checkBitFlipRejection flips a bit near the middle and end of ciphertext
// and verifies DecryptBlock returns pgp.ErrIntegrity with nil plaintext.
func checkBitFlipRejection(t *testing.T, impl cryptomodel.Interface, ct []byte, sk *pgp.SessionKey) {

	t.Helper()

	for _, pos := range []int{len(ct) / 2, len(ct) - 1} {
		tampered := bytes.Clone(ct)
		tampered[pos] ^= 0x01

		plain, err := impl.DecryptBlock(tampered, sk)
		if !errors.Is(err, pgp.ErrIntegrity) {
			t.Fatalf("DecryptBlock(bit flip at %d) err = %v, want pgp.ErrIntegrity", pos, err)
		}

		if len(plain) != 0 {
			t.Fatalf("DecryptBlock(bit flip at %d) leaked %d plaintext bytes", pos, len(plain))
		}
	}
}

// testVerifierToken checks failure-mode row 10: XOR verifier math for
// ciphertexts shorter than, equal to, and longer than 32 bytes.
func testVerifierToken(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	code := make([]byte, cryptomodel.VerifierCodeSize)
	for i := range code {
		code[i] = byte(i + 1)
	}

	for _, n := range []int{0, 1, 15, 31, 32, 64} {
		checkVerifierForLength(t, impl, code, n)
	}

	_, err := impl.VerifierToken([]byte("short"), []byte("ct"))
	if !errors.Is(err, cryptomodel.ErrInvalidVerifierCode) {
		t.Fatalf("VerifierToken(short code) = %v, want ErrInvalidVerifierCode", err)
	}
}

// checkVerifierForLength checks XOR verifier math for a ciphertext of n
// bytes.
func checkVerifierForLength(t *testing.T, impl cryptomodel.Interface, code []byte, n int) {

	t.Helper()

	ct := make([]byte, n)
	for i := range ct {
		ct[i] = byte(verifierByteBase + i)
	}

	gotB64, err := impl.VerifierToken(code, ct)
	if err != nil {
		t.Fatalf("VerifierToken(len=%d): %v", n, err)
	}

	got := decodeBase64(t, gotB64)
	if len(got) != cryptomodel.VerifierCodeSize {
		t.Fatalf("VerifierToken(len=%d) decoded %d bytes, want 32", n, len(got))
	}

	var padded [cryptomodel.VerifierCodeSize]byte
	copy(padded[:], ct)

	for i := range cryptomodel.VerifierCodeSize {
		if want := code[i] ^ padded[i]; got[i] != want {
			t.Fatalf("VerifierToken(len=%d)[%d] = %#x, want %#x", n, i, got[i], want)
		}
	}
}

// newFileKeyAndContentKey creates a throwaway file node key and content
// key through impl.
func newFileKeyAndContentKey(
	t *testing.T,
	impl cryptomodel.Interface,
	fx throwawayFixture,
) (*cryptomodel.GeneratedNodeKey, *cryptomodel.GeneratedContentKey) {

	t.Helper()

	fileNode, err := impl.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  fx.rootKey,
		SigningKey: fx.addressKey,
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	ck, err := impl.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	return fileNode, ck
}
