package lab1

import (
	"encoding/binary"
	"fmt"
)

type DESKeyScheduler struct{}

func NewDESKeyScheduler() *DESKeyScheduler {
	return &DESKeyScheduler{}
}

func leftRotate28(value uint32, n int) uint32 {
	n = n % 28
	return ((value << n) | (value >> (28 - n))) & 0x0FFFFFFF
}

func (ks *DESKeyScheduler) GenerateRoundKeys(key []byte) ([][]byte, error) {
	if len(key) != 8 {
		return nil, fmt.Errorf("DES key must be 8 bytes, got %d", len(key))
	}

	config := PermuteConfig{
		Indexing:  MSBFirst,
		Numbering: OneBased,
	}

	permutedKeyBytes, err := Permute(key, PC1, config)
	if err != nil {
		return nil, fmt.Errorf("PC1 permutation failed: %w", err)
	}

	var key56bit uint64
	paddedBytes := make([]byte, 8)
	copy(paddedBytes[1:], permutedKeyBytes)

	key56bit = binary.BigEndian.Uint64(paddedBytes)

	C := uint32(key56bit >> 28)
	D := uint32(key56bit & 0x0FFFFFFF)

	roundKeys := make([][]byte, 16)

	for round := 0; round < 16; round++ {
		C = leftRotate28(C, LeftShifts[round])
		D = leftRotate28(D, LeftShifts[round])

		cd56bit := (uint64(C) << 28) | uint64(D)

		cdBytes := make([]byte, 7)
		binary.BigEndian.PutUint64(paddedBytes, cd56bit)
		copy(cdBytes, paddedBytes[1:])

		roundKey, err := Permute(cdBytes, PC2, config)
		if err != nil {
			return nil, fmt.Errorf("PC2 permutation failed in round %d: %w", round, err)
		}

		roundKeys[round] = roundKey
	}

	return roundKeys, nil
}
