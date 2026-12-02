package cryptomodel_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// blockFixture holds the keys EncryptBlock needs, generated once per
// writer mode.
type blockFixture struct {
	// model is the writer under test.
	model *cryptomodel.Model
	// nodeKey is the file's unlocked node key.
	nodeKey *pgp.Key
	// signingKey is the unlocked address key.
	signingKey *pgp.Key
	// contentKey is the file's content session key.
	contentKey *pgp.SessionKey
}

// newBlockFixture generates throwaway address, parent and file keys and
// a content key for model.
func newBlockFixture(tb testing.TB, model *cryptomodel.Model) *blockFixture {

	tb.Helper()

	now := time.Now().UTC().Truncate(time.Second)
	addrKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "throwaway@proton.me",
		Passphrase: []byte("addr-pass"),
		Time:       now,
	})
	if err != nil {
		tb.Fatalf("GenerateNodeKey(addr): %v", err)
	}

	fileNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  addrKey,
		SigningKey: addrKey,
		File:       true,
	})
	if err != nil {
		tb.Fatalf("GenerateNodeKey(file): %v", err)
	}

	ck, err := model.GenerateContentKey(fileNode.Key)
	if err != nil {
		tb.Fatalf("GenerateContentKey: %v", err)
	}

	return &blockFixture{model: model, nodeKey: fileNode.Key, signingKey: addrKey, contentKey: ck.SessionKey}
}

// encrypt encrypts plaintext as one block.
func (f *blockFixture) encrypt(tb testing.TB, plaintext []byte) *cryptomodel.EncryptedBlock {

	tb.Helper()

	blk, err := f.model.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:        plaintext,
		NodeKey:          f.nodeKey,
		ContentKey:       f.contentKey,
		SigningKey:       f.signingKey,
		VerificationCode: make([]byte, 32),
	})
	if err != nil {
		tb.Fatalf("EncryptBlock: %v", err)
	}

	return blk
}
