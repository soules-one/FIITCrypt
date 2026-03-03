package camellia

func f(input uint64, key uint64) uint64 {

	x := input ^ key

	t1 := byte(x >> 56)
	t2 := byte(x >> 48)
	t3 := byte(x >> 40)
	t4 := byte(x >> 32)
	t5 := byte(x >> 24)
	t6 := byte(x >> 16)
	t7 := byte(x >> 8)
	t8 := byte(x)

	t1 = SBOX1[t1]
	t2 = sbox2(t2)
	t3 = sbox3(t3)
	t4 = sbox4(t4)
	t5 = sbox2(t5)
	t6 = sbox3(t6)
	t7 = sbox4(t7)
	t8 = SBOX1[t8]

	y1 := t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8
	y2 := t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8
	y3 := t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8
	y4 := t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7
	y5 := t1 ^ t2 ^ t6 ^ t7 ^ t8
	y6 := t2 ^ t3 ^ t5 ^ t7 ^ t8
	y7 := t3 ^ t4 ^ t5 ^ t6 ^ t8
	y8 := t1 ^ t4 ^ t5 ^ t6 ^ t7

	return uint64(y1)<<56 | uint64(y2)<<48 | uint64(y3)<<40 | uint64(y4)<<32 |
		uint64(y5)<<24 | uint64(y6)<<16 | uint64(y7)<<8 | uint64(y8)
}

func fl(input uint64, key uint64) uint64 {

	x1 := uint32(input >> 32)
	x2 := uint32(input)

	k1 := uint32(key >> 32)
	k2 := uint32(key)

	x2 ^= rotateLeft32((x1 & k1), 1)
	x1 ^= (x2 | k2)

	return uint64(x1)<<32 | uint64(x2)
}

func flinv(input uint64, key uint64) uint64 {

	y1 := uint32(input >> 32)
	y2 := uint32(input)

	k1 := uint32(key >> 32)
	k2 := uint32(key)

	y1 ^= (y2 | k2)
	y2 ^= rotateLeft32((y1 & k1), 1)

	return uint64(y1)<<32 | uint64(y2)
}

func rotateLeft32(val uint32, n uint) uint32 {
	return (val << n) | (val >> (32 - n))
}
