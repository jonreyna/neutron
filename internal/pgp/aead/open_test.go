package aead_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/aead"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// seipdInputs is the inputs object of a seipd vector.
type seipdInputs struct {
	// Armored is the armored message holding the SEIPD packet.
	Armored string `json:"armored"`
	// SessionKeyHex is the session key.
	SessionKeyHex string `json:"session_key_hex"`
}

// seipdExpected is the expected object of a seipd vector.
type seipdExpected struct {
	// Version is the SEIPD version.
	Version int `json:"version"`
	// Cipher is the cipher: the session key's in v1, the header's in v2.
	Cipher int `json:"cipher"`
	// PlaintextHex is the decrypted packets.
	PlaintextHex string `json:"plaintext_hex"`
	// MessageKeyHex is the v2 message key HKDF derives.
	MessageKeyHex string `json:"message_key_hex"`
	// IVHex is the v2 IV HKDF derives.
	IVHex string `json:"iv_hex"`
	// Error is "unsupported" when decryption must refuse the packet.
	Error string `json:"error"`
}

// TestVectors opens every v2 seipd vector. Where the vector has a
// plaintext, it seals it again with the same salt and checks that the
// packet is identical; where it expects "unsupported", it checks that
// Open refuses.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "seipd") {
		var (
			in   seipdInputs
			want seipdExpected
		)

		v.Decode(t, &in, &want)

		if want.Version != 2 {
			continue
		}

		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			key := vectortest.Hex(t, in.SessionKeyHex)
			seipd := findSEIPD(t, in.Armored)

			if int(seipd.Cipher) != want.Cipher {
				t.Errorf("cipher = %d, want %d", seipd.Cipher, want.Cipher)
			}

			got, err := aead.Open(seipd, key)

			if want.Error == "unsupported" {
				if !errors.Is(err, packet.ErrUnsupported) {
					t.Errorf("Open() error = %v, want %v", err, packet.ErrUnsupported)
				}

				return
			}

			plaintext := vectortest.Hex(t, want.PlaintextHex)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("Open() = %X, %v, want %X", got, err, plaintext)
			}

			again, err := aead.Seal(bytes.NewReader(seipd.Salt), seipd.Cipher, seipd.AEAD, seipd.ChunkSize, key,
				plaintext)
			if err != nil || !bytes.Equal(again.Data, seipd.Data) {
				t.Errorf("Seal() with the same salt = %X, %v, want %X", again.Data, err, seipd.Data)
			}
		})
	}
}

// findSEIPD returns the SEIPD packet of an armored message.
func findSEIPD(t *testing.T, armored string) *packet.SEIPD {

	t.Helper()

	block, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatal(err)
	}

	packets, err := packet.Parse(block.Data)
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range packets {
		if s, ok := p.(*packet.SEIPD); ok {
			return s
		}
	}

	t.Fatal("found no SEIPD packet")

	return nil
}

// sealedTestPacket seals 200 octets with 64-octet chunks: three full
// chunks, a partial one and the final tag.
func sealedTestPacket(t *testing.T) (*packet.SEIPD, []byte) {

	t.Helper()

	key := bytes.Repeat([]byte{2}, 32)

	p, err := aead.Seal(rand.Reader, packet.CipherAES256, packet.AEADGCM, 0, key, bytes.Repeat([]byte{'z'}, 200))
	if err != nil {
		t.Fatal(err)
	}

	return p, key
}

// TestOpenIntegrity checks that a flipped bit anywhere, a changed header
// field, reordered or missing chunks and truncation all return
// ErrIntegrity and no plaintext.
func TestOpenIntegrity(t *testing.T) {

	t.Parallel()

	sealed, key := sealedTestPacket(t)

	const chunk = 64 + 16

	type testCase struct {
		name   string
		change func(p *packet.SEIPD)
	}

	tests := make([]testCase, 0, 8+len(sealed.Data)*8)
	tests = append(tests, []testCase{
		{name: "another salt", change: func(p *packet.SEIPD) { p.Salt[0] ^= 1 }},
		{name: "another chunk size", change: func(p *packet.SEIPD) { p.ChunkSize = 1 }},
		{name: "swapped chunks", change: func(p *packet.SEIPD) {

			first := bytes.Clone(p.Data[:chunk])
			copy(p.Data[:chunk], p.Data[chunk:2*chunk])
			copy(p.Data[chunk:2*chunk], first)
		}},
		{name: "a dropped chunk", change: func(p *packet.SEIPD) { p.Data = append(p.Data[:chunk], p.Data[2*chunk:]...) }},
		{name: "a dropped final tag", change: func(p *packet.SEIPD) { p.Data = p.Data[:len(p.Data)-16] }},
		{name: "a dropped last chunk", change: func(p *packet.SEIPD) {
			p.Data = append(p.Data[:3*chunk], p.Data[len(p.Data)-16:]...)
		}},
		{name: "fewer than 16 octets", change: func(p *packet.SEIPD) { p.Data = p.Data[:15] }},
		{name: "a chunk tail under one tag", change: func(p *packet.SEIPD) {
			p.Data = append(p.Data[:3*chunk+5], p.Data[len(p.Data)-16:]...)
		}},
	}...)

	for bit := range len(sealed.Data) * 8 {
		tests = append(tests, testCase{name: "flipped bit", change: func(p *packet.SEIPD) { p.Data[bit/8] ^= 1 << (bit % 8) }})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p := *sealed
			p.Salt = bytes.Clone(sealed.Salt)
			p.Data = bytes.Clone(sealed.Data)
			tc.change(&p)

			got, err := aead.Open(&p, key)
			if !errors.Is(err, aead.ErrIntegrity) || got != nil {
				t.Errorf("Open() = %d octets, %v, want nil, %v", len(got), err, aead.ErrIntegrity)
			}
		})
	}
}

// TestRoundTrip checks that Open returns what Seal was given at the chunk
// boundaries, and that Seal writes one tag per chunk plus the final tag.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		alg    packet.CipherAlgorithm
		size   int
		chunks int
	}{
		{name: "empty is one empty chunk", alg: packet.CipherAES256, size: 0, chunks: 1},
		{name: "one octet", alg: packet.CipherAES256, size: 1, chunks: 1},
		{name: "one short of a chunk", alg: packet.CipherAES256, size: 63, chunks: 1},
		{name: "exactly one chunk", alg: packet.CipherAES128, size: 64, chunks: 1},
		{name: "one over a chunk", alg: packet.CipherAES192, size: 65, chunks: 2},
		{name: "exactly two chunks", alg: packet.CipherAES256, size: 128, chunks: 2},
		{name: "many chunks", alg: packet.CipherAES256, size: 1000, chunks: 16},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			key := bytes.Repeat([]byte{4}, tc.alg.KeySize())
			plaintext := bytes.Repeat([]byte{'q'}, tc.size)

			p, err := aead.Seal(rand.Reader, tc.alg, packet.AEADGCM, 0, key, plaintext)
			if err != nil {
				t.Fatal(err)
			}

			if want := tc.size + (tc.chunks+1)*16; len(p.Data) != want {
				t.Errorf("Seal() wrote %d octets, want %d", len(p.Data), want)
			}

			got, err := aead.Open(p, key)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Errorf("Open(Seal()) = %d octets, %v, want %d", len(got), err, tc.size)
			}
		})
	}
}

// TestSealSalts checks that every Seal draws a new salt, so no two
// packets share a message key.
func TestSealSalts(t *testing.T) {

	t.Parallel()

	key := make([]byte, 32)
	seen := make(map[string]bool)

	for range 1000 {
		p, err := aead.Seal(rand.Reader, packet.CipherAES256, packet.AEADGCM, 16, key, nil)
		if err != nil {
			t.Fatal(err)
		}

		if seen[string(p.Salt)] {
			t.Fatalf("salt %X repeated", p.Salt)
		}

		seen[string(p.Salt)] = true
	}
}

// TestErrors checks the headers and keys Seal and Open refuse.
func TestErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		alg       packet.CipherAlgorithm
		mode      packet.AEADAlgorithm
		chunkSize uint8
		key       []byte
		wantErr   error
	}{
		{name: "OCB", alg: packet.CipherAES128, mode: packet.AEADOCB, key: make([]byte, 16),
			wantErr: packet.ErrUnsupported},
		{name: "EAX", alg: packet.CipherAES128, mode: packet.AEADEAX, key: make([]byte, 16),
			wantErr: packet.ErrUnsupported},
		{name: "Camellia", alg: packet.CipherCamellia128, mode: packet.AEADGCM, key: make([]byte, 16),
			wantErr: packet.ErrUnsupported},
		{name: "a chunk size octet over 16", alg: packet.CipherAES128, mode: packet.AEADGCM, chunkSize: 17,
			key: make([]byte, 16), wantErr: packet.ErrMalformed},
		{name: "a key of the wrong size", alg: packet.CipherAES256, mode: packet.AEADGCM, key: make([]byte, 16),
			wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			_, err := aead.Seal(rand.Reader, tc.alg, tc.mode, tc.chunkSize, tc.key, nil)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Seal() error = %v, want %v", err, tc.wantErr)
			}

			p := &packet.SEIPD{Version: 2, Cipher: tc.alg, AEAD: tc.mode, ChunkSize: tc.chunkSize,
				Salt: make([]byte, 32), Data: make([]byte, 32)}
			if _, err := aead.Open(p, tc.key); !errors.Is(err, tc.wantErr) {
				t.Errorf("Open() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("a v1 packet", func(t *testing.T) {

		t.Parallel()

		if _, err := aead.Open(&packet.SEIPD{Version: 1}, nil); !errors.Is(err, packet.ErrUnsupported) {
			t.Errorf("Open() error = %v, want %v", err, packet.ErrUnsupported)
		}
	})

	t.Run("a short salt", func(t *testing.T) {

		t.Parallel()

		p := &packet.SEIPD{Version: 2, Cipher: packet.CipherAES128, AEAD: packet.AEADGCM, Salt: make([]byte, 31)}
		if _, err := aead.Open(p, make([]byte, 16)); !errors.Is(err, packet.ErrMalformed) {
			t.Errorf("Open() error = %v, want %v", err, packet.ErrMalformed)
		}
	})
}

// FuzzOpen checks that Open never panics, never returns plaintext with an
// error, and that whatever it accepts seals back to the same packet.
func FuzzOpen(f *testing.F) {

	key := bytes.Repeat([]byte{6}, 16)

	p, err := aead.Seal(rand.Reader, packet.CipherAES128, packet.AEADGCM, 0, key, bytes.Repeat([]byte{1}, 100))
	if err != nil {
		f.Fatal(err)
	}

	f.Add(p.Salt, uint8(0), p.Data)
	f.Add(make([]byte, 32), uint8(16), make([]byte, 16))

	f.Fuzz(func(t *testing.T, salt []byte, chunkSize uint8, data []byte) {

		in := &packet.SEIPD{Version: 2, Cipher: packet.CipherAES128, AEAD: packet.AEADGCM, ChunkSize: chunkSize,
			Salt: salt, Data: data}

		got, err := aead.Open(in, key)
		if err != nil {
			if got != nil {
				t.Fatal("Open() returned plaintext with an error")
			}

			return
		}

		again, err := aead.Seal(bytes.NewReader(salt), in.Cipher, in.AEAD, chunkSize, key, got)
		if err != nil || (len(got) > 0 && !bytes.Equal(again.Data, data)) {
			t.Fatalf("Seal(Open()) = %X, %v, want %X", again.Data, err, data)
		}
	})
}
