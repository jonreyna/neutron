package armor

// CRC24 parameters (RFC 9580 §6.1).
const (
	// crc24Init is the initial CRC value.
	crc24Init = 0xB704CE
	// crc24Poly is the generator polynomial.
	crc24Poly = 0x1864CFB
	// crc24Mask keeps the low 24 bits.
	crc24Mask = 0xFFFFFF
	// crc24TopBit is the bit that overflows 24 bits during the shift.
	crc24TopBit = 0x1000000
	// crc24ByteShift moves an octet to the top of the 24-bit register.
	crc24ByteShift = 16
)

// crc24 returns the CRC24 checksum of data, computed bit by bit as in
// RFC 9580 §6.1. Armored data is small, so no table is needed.
func crc24(data []byte) uint32 {

	crc := uint32(crc24Init)

	for _, b := range data {
		crc ^= uint32(b) << crc24ByteShift

		for range 8 {
			crc <<= 1
			if crc&crc24TopBit != 0 {
				crc ^= crc24Poly
			}
		}
	}

	return crc & crc24Mask
}
