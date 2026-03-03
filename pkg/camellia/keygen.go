package camellia

func (c *CamelliaCipher) generateSubkeys(key []byte) error {
	keyLen := len(key)

	var kl, kr uint128

	if keyLen == KeySize128 {
		kl = bytesToUint128(key)
		kr = uint128{0, 0}
	} else if keyLen == KeySize192 {

		kl = bytesToUint128(key[0:16])
		rightmost64 := bytesToUint64(key[16:24])
		kr = uint128{
			hi: rightmost64,
			lo: ^rightmost64,
		}
	} else {
		kl = bytesToUint128(key[0:16])
		kr = bytesToUint128(key[16:32])
	}

	ka := c.generateKA(kl, kr)
	kb := c.generateKB(ka, kr, keyLen)

	if keyLen == KeySize128 {
		c.generateSubkeys128(kl, ka)
	} else {
		c.generateSubkeys192_256(kl, kr, ka, kb)
	}

	return nil
}

func (c *CamelliaCipher) generateKA(kl, kr uint128) uint128 {

	klXorKr := xorUint128(kl, kr)
	d1 := klXorKr.hi
	d2 := klXorKr.lo

	d2 ^= f(d1, Sigma[0])
	d1 ^= f(d2, Sigma[1])

	d1 ^= kl.hi
	d2 ^= kl.lo

	d2 ^= f(d1, Sigma[2])
	d1 ^= f(d2, Sigma[3])

	return uint128{hi: d1, lo: d2}
}

func (c *CamelliaCipher) generateKB(ka, kr uint128, keyLen int) uint128 {
	if keyLen == KeySize128 {
		return uint128{0, 0}
	}

	kaXorKr := xorUint128(ka, kr)
	d1 := kaXorKr.hi
	d2 := kaXorKr.lo

	d2 ^= f(d1, Sigma[4])
	d1 ^= f(d2, Sigma[5])

	return uint128{hi: d1, lo: d2}
}

func (c *CamelliaCipher) generateSubkeys128(kl, ka uint128) {

	c.kw[0] = rotateLeft128(kl, 0).hi
	c.kw[1] = rotateLeft128(kl, 0).lo
	c.k[0] = rotateLeft128(ka, 0).hi
	c.k[1] = rotateLeft128(ka, 0).lo
	c.k[2] = rotateLeft128(kl, 15).hi
	c.k[3] = rotateLeft128(kl, 15).lo
	c.k[4] = rotateLeft128(ka, 15).hi
	c.k[5] = rotateLeft128(ka, 15).lo
	c.ke[0] = rotateLeft128(ka, 30).hi
	c.ke[1] = rotateLeft128(ka, 30).lo
	c.k[6] = rotateLeft128(kl, 45).hi
	c.k[7] = rotateLeft128(kl, 45).lo
	c.k[8] = rotateLeft128(ka, 45).hi
	c.k[9] = rotateLeft128(kl, 60).lo
	c.k[10] = rotateLeft128(ka, 60).hi
	c.k[11] = rotateLeft128(ka, 60).lo
	c.ke[2] = rotateLeft128(kl, 77).hi
	c.ke[3] = rotateLeft128(kl, 77).lo
	c.k[12] = rotateLeft128(kl, 94).hi
	c.k[13] = rotateLeft128(kl, 94).lo
	c.k[14] = rotateLeft128(ka, 94).hi
	c.k[15] = rotateLeft128(ka, 94).lo
	c.k[16] = rotateLeft128(kl, 111).hi
	c.k[17] = rotateLeft128(kl, 111).lo
	c.kw[2] = rotateLeft128(ka, 111).hi
	c.kw[3] = rotateLeft128(ka, 111).lo
}

func (c *CamelliaCipher) generateSubkeys192_256(kl, kr, ka, kb uint128) {

	c.kw[0] = rotateLeft128(kl, 0).hi
	c.kw[1] = rotateLeft128(kl, 0).lo
	c.k[0] = rotateLeft128(kb, 0).hi
	c.k[1] = rotateLeft128(kb, 0).lo
	c.k[2] = rotateLeft128(kr, 15).hi
	c.k[3] = rotateLeft128(kr, 15).lo
	c.k[4] = rotateLeft128(ka, 15).hi
	c.k[5] = rotateLeft128(ka, 15).lo
	c.ke[0] = rotateLeft128(kr, 30).hi
	c.ke[1] = rotateLeft128(kr, 30).lo
	c.k[6] = rotateLeft128(kb, 30).hi
	c.k[7] = rotateLeft128(kb, 30).lo
	c.k[8] = rotateLeft128(kl, 45).hi
	c.k[9] = rotateLeft128(kl, 45).lo
	c.k[10] = rotateLeft128(ka, 45).hi
	c.k[11] = rotateLeft128(ka, 45).lo
	c.ke[2] = rotateLeft128(kl, 60).hi
	c.ke[3] = rotateLeft128(kl, 60).lo
	c.k[12] = rotateLeft128(kr, 60).hi
	c.k[13] = rotateLeft128(kr, 60).lo
	c.k[14] = rotateLeft128(kb, 60).hi
	c.k[15] = rotateLeft128(kb, 60).lo
	c.k[16] = rotateLeft128(kl, 77).hi
	c.k[17] = rotateLeft128(kl, 77).lo
	c.ke[4] = rotateLeft128(ka, 77).hi
	c.ke[5] = rotateLeft128(ka, 77).lo
	c.k[18] = rotateLeft128(kr, 94).hi
	c.k[19] = rotateLeft128(kr, 94).lo
	c.k[20] = rotateLeft128(ka, 94).hi
	c.k[21] = rotateLeft128(ka, 94).lo
	c.k[22] = rotateLeft128(kl, 111).hi
	c.k[23] = rotateLeft128(kl, 111).lo
	c.kw[2] = rotateLeft128(kb, 111).hi
	c.kw[3] = rotateLeft128(kb, 111).lo
}

type uint128 struct {
	hi uint64
	lo uint64
}

func bytesToUint128(b []byte) uint128 {
	return uint128{
		hi: bytesToUint64(b[0:8]),
		lo: bytesToUint64(b[8:16]),
	}
}

func xorUint128(a, b uint128) uint128 {
	return uint128{
		hi: a.hi ^ b.hi,
		lo: a.lo ^ b.lo,
	}
}

func rotateLeft128(val uint128, n uint) uint128 {
	if n == 0 {
		return val
	}

	if n >= 128 {
		n = n % 128
	}

	if n == 0 {
		return val
	}

	if n < 64 {
		return uint128{
			hi: (val.hi << n) | (val.lo >> (64 - n)),
			lo: (val.lo << n) | (val.hi >> (64 - n)),
		}
	}

	n -= 64
	if n == 0 {
		return uint128{hi: val.lo, lo: val.hi}
	}

	return uint128{
		hi: (val.lo << n) | (val.hi >> (64 - n)),
		lo: (val.hi << n) | (val.lo >> (64 - n)),
	}
}
