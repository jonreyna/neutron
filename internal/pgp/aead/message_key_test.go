package aead

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// messageKeyInputs is the part of a seipd vector's inputs this test uses.
type messageKeyInputs struct {
	// Armored is the armored message holding the SEIPD packet.
	Armored string `json:"armored"`
	// SessionKeyHex is the session key.
	SessionKeyHex string `json:"session_key_hex"`
}

// messageKeyExpected is the expected object of a seipd vector.
type messageKeyExpected struct {
	// Version is the SEIPD version.
	Version int `json:"version"`
	// Cipher is the cipher.
	Cipher int `json:"cipher"`
	// PlaintextHex is the decrypted packets.
	PlaintextHex string `json:"plaintext_hex"`
	// MessageKeyHex is the message key HKDF derives.
	MessageKeyHex string `json:"message_key_hex"`
	// IVHex is the IV HKDF derives.
	IVHex string `json:"iv_hex"`
	// Error is "unsupported" when decryption must refuse the packet.
	Error string `json:"error"`
}

// TestMessageKeyVectors checks the IV that newMessageKey derives, and
// through a known plaintext the message key, against the intermediate
// values RFC 9580 Appendix A.11.4 gives.
func TestMessageKeyVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "seipd") {
		var (
			in   messageKeyInputs
			want messageKeyExpected
		)

		v.Decode(t, &in, &want)

		if want.IVHex == "" {
			continue
		}

		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			block, err := armor.Decode([]byte(in.Armored))
			if err != nil {
				t.Fatal(err)
			}

			packets, err := packet.Parse(block.Data)
			if err != nil {
				t.Fatal(err)
			}

			seipd, ok := packets[len(packets)-1].(*packet.SEIPD)
			if !ok {
				t.Fatal("the last packet isn't SEIPD")
			}

			k, err := newMessageKey(seipd, vectortest.Hex(t, in.SessionKeyHex))
			if err != nil {
				t.Fatal(err)
			}

			if iv := vectortest.Hex(t, want.IVHex); !bytes.Equal(k.iv, iv) {
				t.Errorf("IV = %X, want %X", k.iv, iv)
			}

			// A key built from the RFC's message key must open the first
			// chunk too.
			byRFC, err := packet.CipherAES128.NewBlock(vectortest.Hex(t, want.MessageKeyHex))
			if err != nil {
				t.Fatal(err)
			}

			ours := make([]byte, 16)
			theirs := make([]byte, 16)
			k.aead.Seal(ours[:0], k.nonce(0), nil, k.ad)

			rfc := *k
			if rfc.aead, err = newGCM(byRFC); err != nil {
				t.Fatal(err)
			}

			rfc.aead.Seal(theirs[:0], k.nonce(0), nil, k.ad)

			if !bytes.Equal(ours, theirs) {
				t.Errorf("message key differs from the RFC's: tags %X and %X", ours, theirs)
			}
		})
	}
}

// TestOpenAcceptsZeroChunks checks that Open reads a packet holding only
// the final tag, which a writer that emits no empty chunk would produce
// for an empty plaintext.
func TestOpenAcceptsZeroChunks(t *testing.T) {

	t.Parallel()

	key := make([]byte, 16)
	p := &packet.SEIPD{Version: seipdVersion, Cipher: packet.CipherAES128, AEAD: packet.AEADGCM,
		Salt: make([]byte, saltSize)}

	k, err := newMessageKey(p, key)
	if err != nil {
		t.Fatal(err)
	}

	p.Data = k.aead.Seal(nil, k.nonce(0), nil, k.finalAD(0))

	got, err := Open(p, key)
	if err != nil || len(got) != 0 {
		t.Errorf("Open() = %X, %v, want an empty plaintext", got, err)
	}
}
