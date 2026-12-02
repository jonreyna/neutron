package pgp_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// FuzzReadKey checks that ReadKey never panics, and that every key it
// reads writes out and reads back with the same fingerprint.
func FuzzReadKey(f *testing.F) {

	for _, kind := range []string{"key", "ecdh", "eddsa-legacy"} {
		for _, v := range vectortest.Load(f, kind) {
			var in struct {
				Key string `json:"key"`
			}

			if err := json.Unmarshal(v.Inputs, &in); err == nil && in.Key != "" {
				f.Add([]byte(in.Key))
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {

		k, err := pgp.ReadKey(data)
		if err != nil {
			return
		}

		again, err := k.Append(nil)
		if err != nil {
			t.Fatalf("Append() error = %v", err)
		}

		k2, err := pgp.ReadKey(again)
		if err != nil || !bytes.Equal(k2.Fingerprint(), k.Fingerprint()) {
			t.Fatalf("ReadKey(Append()) = %v, %v, want fingerprint %X", k2, err, k.Fingerprint())
		}
	})
}

// FuzzDecrypt checks that Decrypt never panics on any message, with a
// keyring or a session key of either kind, and never returns a message
// with an error.
func FuzzDecrypt(f *testing.F) {

	var keys *pgp.Keyring

	for _, kind := range []string{"decrypt", "ecdh", "seipd"} {
		for _, v := range vectortest.Load(f, kind) {
			var in struct {
				Key     string `json:"key"`
				Armored string `json:"armored"`
			}

			if err := json.Unmarshal(v.Inputs, &in); err != nil {
				continue
			}

			f.Add([]byte(in.Armored))

			if kr, err := pgp.ReadKeyring([]byte(in.Key)); err == nil && keys == nil {
				keys = kr
			}
		}
	}

	key := bytes.Repeat([]byte{0x42}, packet.CipherAES256.KeySize())
	decryptions := []*pgp.Decryption{
		{Keys: keys, Verifiers: keys},
		{SessionKey: &pgp.SessionKey{Cipher: packet.CipherAES256, Key: key}, Verifiers: keys},
		{SessionKey: &pgp.SessionKey{Cipher: packet.CipherAES256, AEAD: packet.AEADGCM, Key: key}, Verifiers: keys},
	}

	f.Fuzz(func(t *testing.T, data []byte) {

		for _, d := range decryptions {
			if msg, err := pgp.Decrypt(data, d); err != nil && msg != nil {
				t.Fatalf("Decrypt() returned a message with error %v", err)
			}
		}
	})
}

// FuzzVerifyCleartext checks that VerifyCleartext never panics and never
// returns text with an error.
func FuzzVerifyCleartext(f *testing.F) {

	var keys *pgp.Keyring

	for _, v := range vectortest.Load(f, "cleartext") {
		var in struct {
			Key       string `json:"key"`
			Cleartext string `json:"cleartext"`
		}

		if err := json.Unmarshal(v.Inputs, &in); err != nil {
			continue
		}

		f.Add([]byte(in.Cleartext))

		if kr, err := pgp.ReadKeyring([]byte(in.Key)); err == nil {
			if keys == nil {
				keys = kr
			} else {
				keys.Keys = append(keys.Keys, kr.Keys...)
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {

		if text, err := pgp.VerifyCleartext(keys, data); err != nil && text != nil {
			t.Fatalf("VerifyCleartext() returned text with error %v", err)
		}
	})
}
