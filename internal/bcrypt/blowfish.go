package bcrypt

// blowfish holds the expanded P-array and four S-boxes of a Blowfish or
// Eksblowfish state.
type blowfish struct {
	// p is the 18-word Feistel subkey array.
	p [blowfishPCount]uint32
	// s holds the four 256-word substitution boxes.
	s [blowfishSBoxCount][blowfishSBoxSize]uint32
}

// Blowfish cipher parameters.
const (
	// blowfishRounds is the number of Feistel rounds in Blowfish.
	blowfishRounds = 16
	// blowfishSBoxCount is the number of S-boxes in Blowfish.
	blowfishSBoxCount = 4
	// blowfishSBoxSize is the number of 32-bit entries per S-box.
	blowfishSBoxSize = 256
	// blowfishPCount is the number of 32-bit subkeys in the P-array.
	blowfishPCount = 18
	// wordBytes is the number of bytes in a 32-bit Blowfish word.
	wordBytes = 4
	// byteShift24 extracts the most significant byte of a uint32.
	byteShift24 = 24
	// byteShift16 extracts the second byte of a uint32.
	byteShift16 = 16
	// byteShift8 extracts the third byte of a uint32.
	byteShift8 = 8
	// byteMask keeps the low 8 bits of a uint32.
	byteMask = 0xff
)

// newBlowfish initializes a standard Blowfish state with key (Schneier,
// 1993). key must be non-empty.
func newBlowfish(key []byte) *blowfish {

	b := &blowfish{p: initialP, s: initialS}
	b.expandKey(nil, key)

	return b
}

// newEksBlowfish runs the Expensive Key Schedule for bcrypt with cost (log2
// rounds), a 16-byte salt and a prepared password key.
func newEksBlowfish(cost int, salt, key []byte) *blowfish {

	b := &blowfish{p: initialP, s: initialS}
	b.expandKey(salt, key)

	rounds := uint64(1) << uint(cost)
	for range rounds {
		b.expandKey(nil, key)
		b.expandKey(nil, salt)
	}

	return b
}

// expandKey mixes key and optional salt into the P-array and S-boxes. When
// salt is nil, this is the standard Blowfish key schedule; when salt is
// non-empty, it is Eksblowfish's ExpandKey(state, salt, key).
func (b *blowfish) expandKey(salt, key []byte) {

	var keyOff int

	for i := range b.p {
		var word uint32
		word, keyOff = nextWord(key, keyOff)
		b.p[i] ^= word
	}

	var saltOff int
	var block [2]uint32

	for i := 0; i < len(b.p); i += 2 {
		saltOff = b.mixBlock(&block, salt, saltOff)
		b.p[i] = block[0]
		b.p[i+1] = block[1]
	}

	for box := range b.s {
		for i := 0; i < len(b.s[box]); i += 2 {
			saltOff = b.mixBlock(&block, salt, saltOff)
			b.s[box][i] = block[0]
			b.s[box][i+1] = block[1]
		}
	}
}

// mixBlock optionally XORs two words of salt into block and encrypts block
// in place, returning the updated cyclic salt offset.
func (b *blowfish) mixBlock(block *[2]uint32, salt []byte, saltOff int) int {

	if len(salt) > 0 {
		var w0, w1 uint32
		w0, saltOff = nextWord(salt, saltOff)
		w1, saltOff = nextWord(salt, saltOff)
		block[0] ^= w0
		block[1] ^= w1
	}

	b.encrypt(block)

	return saltOff
}

// encrypt encrypts a 64-bit block (two big-endian 32-bit words) in place.
func (b *blowfish) encrypt(block *[2]uint32) {

	l := block[0] ^ b.p[0]
	r := block[1]

	for i := 0; i < blowfishRounds; i += 2 {
		r ^= b.feistel(l) ^ b.p[i+1]
		l ^= b.feistel(r) ^ b.p[i+2]
	}

	block[0] = r ^ b.p[blowfishRounds+1]
	block[1] = l
}

// feistel evaluates Blowfish's non-linear F function on x.
func (b *blowfish) feistel(x uint32) uint32 {

	a := b.s[0][(x>>byteShift24)&byteMask]
	c := b.s[1][(x>>byteShift16)&byteMask]
	d := b.s[2][(x>>byteShift8)&byteMask]
	e := b.s[3][x&byteMask]

	return ((a + c) ^ d) + e
}

// clear zeroes the expanded subkeys and S-boxes.
func (b *blowfish) clear() {

	clear(b.p[:])

	for i := range b.s {
		clear(b.s[i][:])
	}
}

// nextWord reads four bytes cyclically from data starting at off as a
// big-endian uint32 and returns the word and next offset.
func nextWord(data []byte, off int) (uint32, int) {

	var word uint32

	for range wordBytes {
		word = (word << byteShift8) | uint32(data[off])
		off++
		if off == len(data) {
			off = 0
		}
	}

	return word, off
}
