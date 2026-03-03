package des3

import (
	"CRYPTLABS/pkg/lab1"
	"fmt"
)

const (
	TripleDESBlockSize = 8
)

type TripleDESCipher struct {
	c1 lab1.BlockCipher
	c2 lab1.BlockCipher
	c3 lab1.BlockCipher
}

func NewTripleDESCipher() lab1.BlockCipher {
	return &TripleDESCipher{
		c1: lab1.NewDESCipher(),
		c2: lab1.NewDESCipher(),
		c3: lab1.NewDESCipher(),
	}
}

func (t *TripleDESCipher) SetKey(key []byte) error {
	if len(key) != 16 && len(key) != 24 {
		return fmt.Errorf("3DES key must be 16 or 24 bytes, got %d", len(key))
	}

	k1 := make([]byte, 8)
	k2 := make([]byte, 8)
	k3 := make([]byte, 8)

	copy(k1, key[0:8])
	copy(k2, key[8:16])

	if len(key) == 16 {
		copy(k3, k1)
	} else {
		copy(k3, key[16:24])
	}

	if err := t.c1.SetKey(k1); err != nil {
		return err
	}
	if err := t.c2.SetKey(k2); err != nil {
		return err
	}
	if err := t.c3.SetKey(k3); err != nil {
		return err
	}

	return nil
}

func (t *TripleDESCipher) EncryptBlock(plaintext []byte) ([]byte, error) {
	if len(plaintext) != TripleDESBlockSize {
		return nil, fmt.Errorf("block size must be %d bytes, got %d", TripleDESBlockSize, len(plaintext))
	}
	b1, err := t.c1.EncryptBlock(plaintext)
	if err != nil {
		return nil, err
	}
	b2, err := t.c2.DecryptBlock(b1)
	if err != nil {
		return nil, err
	}
	b3, err := t.c3.EncryptBlock(b2)
	if err != nil {
		return nil, err
	}
	return b3, nil
}

func (t *TripleDESCipher) DecryptBlock(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != TripleDESBlockSize {
		return nil, fmt.Errorf("block size must be %d bytes, got %d", TripleDESBlockSize, len(ciphertext))
	}

	b1, err := t.c3.DecryptBlock(ciphertext)
	if err != nil {
		return nil, err
	}

	b2, err := t.c2.EncryptBlock(b1)
	if err != nil {
		return nil, err
	}

	b3, err := t.c1.DecryptBlock(b2)
	if err != nil {
		return nil, err
	}

	return b3, nil
}

func (t *TripleDESCipher) BlockSize() int {
	return TripleDESBlockSize
}
