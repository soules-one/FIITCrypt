package camellia

import (
	"CRYPTLABS/pkg/lab1"
	"fmt"
)

type CamelliaCipher struct {
	kw        [4]uint64
	k         [24]uint64
	ke        [6]uint64
	numRounds int
	keySize   int
}

func NewCamelliaCipher() lab1.BlockCipher {
	return &CamelliaCipher{}
}

func (c *CamelliaCipher) SetKey(key []byte) error {
	keyLen := len(key)

	if keyLen != KeySize128 && keyLen != KeySize192 && keyLen != KeySize256 {
		return fmt.Errorf("invalid key size: %d bytes (expected 16, 24, or 32)", keyLen)
	}

	c.keySize = keyLen

	if keyLen == KeySize128 {
		c.numRounds = Rounds128
	} else {
		c.numRounds = Rounds256
	}

	if err := c.generateSubkeys(key); err != nil {
		return fmt.Errorf("subkey generation failed: %w", err)
	}

	return nil
}

func (c *CamelliaCipher) EncryptBlock(plaintext []byte) ([]byte, error) {
	if len(plaintext) != BlockSize128 {
		return nil, fmt.Errorf("invalid block size: expected %d bytes, got %d", BlockSize128, len(plaintext))
	}

	d1 := bytesToUint64(plaintext[0:8])
	d2 := bytesToUint64(plaintext[8:16])

	d1 ^= c.kw[0]
	d2 ^= c.kw[1]

	if c.numRounds == 18 {
		d1, d2 = c.encryptRounds18(d1, d2)
	} else {
		d1, d2 = c.encryptRounds24(d1, d2)
	}

	d2 ^= c.kw[2]
	d1 ^= c.kw[3]

	ciphertext := make([]byte, BlockSize128)
	uint64ToBytes(d2, ciphertext[0:8])
	uint64ToBytes(d1, ciphertext[8:16])

	return ciphertext, nil
}

func (c *CamelliaCipher) DecryptBlock(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != BlockSize128 {
		return nil, fmt.Errorf("invalid block size: expected %d bytes, got %d", BlockSize128, len(ciphertext))
	}

	d2 := bytesToUint64(ciphertext[0:8])
	d1 := bytesToUint64(ciphertext[8:16])

	d2 ^= c.kw[2]
	d1 ^= c.kw[3]

	if c.numRounds == 18 {
		d1, d2 = c.decryptRounds18(d1, d2)
	} else {
		d1, d2 = c.decryptRounds24(d1, d2)
	}

	d1 ^= c.kw[0]
	d2 ^= c.kw[1]

	plaintext := make([]byte, BlockSize128)
	uint64ToBytes(d1, plaintext[0:8])
	uint64ToBytes(d2, plaintext[8:16])

	return plaintext, nil
}

func (c *CamelliaCipher) BlockSize() int {
	return BlockSize128
}

func (c *CamelliaCipher) encryptRounds18(d1, d2 uint64) (uint64, uint64) {
	d2 ^= f(d1, c.k[0])
	d1 ^= f(d2, c.k[1])
	d2 ^= f(d1, c.k[2])
	d1 ^= f(d2, c.k[3])
	d2 ^= f(d1, c.k[4])
	d1 ^= f(d2, c.k[5])

	d1 = fl(d1, c.ke[0])
	d2 = flinv(d2, c.ke[1])

	d2 ^= f(d1, c.k[6])
	d1 ^= f(d2, c.k[7])
	d2 ^= f(d1, c.k[8])
	d1 ^= f(d2, c.k[9])
	d2 ^= f(d1, c.k[10])
	d1 ^= f(d2, c.k[11])

	d1 = fl(d1, c.ke[2])
	d2 = flinv(d2, c.ke[3])

	d2 ^= f(d1, c.k[12])
	d1 ^= f(d2, c.k[13])
	d2 ^= f(d1, c.k[14])
	d1 ^= f(d2, c.k[15])
	d2 ^= f(d1, c.k[16])
	d1 ^= f(d2, c.k[17])

	return d1, d2
}

func (c *CamelliaCipher) encryptRounds24(d1, d2 uint64) (uint64, uint64) {

	d2 ^= f(d1, c.k[0])
	d1 ^= f(d2, c.k[1])
	d2 ^= f(d1, c.k[2])
	d1 ^= f(d2, c.k[3])
	d2 ^= f(d1, c.k[4])
	d1 ^= f(d2, c.k[5])

	d1 = fl(d1, c.ke[0])
	d2 = flinv(d2, c.ke[1])

	d2 ^= f(d1, c.k[6])
	d1 ^= f(d2, c.k[7])
	d2 ^= f(d1, c.k[8])
	d1 ^= f(d2, c.k[9])
	d2 ^= f(d1, c.k[10])
	d1 ^= f(d2, c.k[11])

	d1 = fl(d1, c.ke[2])
	d2 = flinv(d2, c.ke[3])

	d2 ^= f(d1, c.k[12])
	d1 ^= f(d2, c.k[13])
	d2 ^= f(d1, c.k[14])
	d1 ^= f(d2, c.k[15])
	d2 ^= f(d1, c.k[16])
	d1 ^= f(d2, c.k[17])

	d1 = fl(d1, c.ke[4])
	d2 = flinv(d2, c.ke[5])

	d2 ^= f(d1, c.k[18])
	d1 ^= f(d2, c.k[19])
	d2 ^= f(d1, c.k[20])
	d1 ^= f(d2, c.k[21])
	d2 ^= f(d1, c.k[22])
	d1 ^= f(d2, c.k[23])

	return d1, d2
}

func (c *CamelliaCipher) decryptRounds18(d1, d2 uint64) (uint64, uint64) {

	d1 ^= f(d2, c.k[17])
	d2 ^= f(d1, c.k[16])
	d1 ^= f(d2, c.k[15])
	d2 ^= f(d1, c.k[14])
	d1 ^= f(d2, c.k[13])
	d2 ^= f(d1, c.k[12])

	d2 = fl(d2, c.ke[3])
	d1 = flinv(d1, c.ke[2])

	d1 ^= f(d2, c.k[11])
	d2 ^= f(d1, c.k[10])
	d1 ^= f(d2, c.k[9])
	d2 ^= f(d1, c.k[8])
	d1 ^= f(d2, c.k[7])
	d2 ^= f(d1, c.k[6])

	d2 = fl(d2, c.ke[1])
	d1 = flinv(d1, c.ke[0])

	d1 ^= f(d2, c.k[5])
	d2 ^= f(d1, c.k[4])
	d1 ^= f(d2, c.k[3])
	d2 ^= f(d1, c.k[2])
	d1 ^= f(d2, c.k[1])
	d2 ^= f(d1, c.k[0])

	return d1, d2
}

func (c *CamelliaCipher) decryptRounds24(d1, d2 uint64) (uint64, uint64) {

	d1 ^= f(d2, c.k[23])
	d2 ^= f(d1, c.k[22])
	d1 ^= f(d2, c.k[21])
	d2 ^= f(d1, c.k[20])
	d1 ^= f(d2, c.k[19])
	d2 ^= f(d1, c.k[18])

	d2 = fl(d2, c.ke[5])
	d1 = flinv(d1, c.ke[4])

	d1 ^= f(d2, c.k[17])
	d2 ^= f(d1, c.k[16])
	d1 ^= f(d2, c.k[15])
	d2 ^= f(d1, c.k[14])
	d1 ^= f(d2, c.k[13])
	d2 ^= f(d1, c.k[12])

	d2 = fl(d2, c.ke[3])
	d1 = flinv(d1, c.ke[2])

	d1 ^= f(d2, c.k[11])
	d2 ^= f(d1, c.k[10])
	d1 ^= f(d2, c.k[9])
	d2 ^= f(d1, c.k[8])
	d1 ^= f(d2, c.k[7])
	d2 ^= f(d1, c.k[6])

	d2 = fl(d2, c.ke[1])
	d1 = flinv(d1, c.ke[0])

	d1 ^= f(d2, c.k[5])
	d2 ^= f(d1, c.k[4])
	d1 ^= f(d2, c.k[3])
	d2 ^= f(d1, c.k[2])
	d1 ^= f(d2, c.k[1])
	d2 ^= f(d1, c.k[0])

	return d1, d2
}

func bytesToUint64(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}

func uint64ToBytes(val uint64, b []byte) {
	b[0] = byte(val >> 56)
	b[1] = byte(val >> 48)
	b[2] = byte(val >> 40)
	b[3] = byte(val >> 32)
	b[4] = byte(val >> 24)
	b[5] = byte(val >> 16)
	b[6] = byte(val >> 8)
	b[7] = byte(val)
}
