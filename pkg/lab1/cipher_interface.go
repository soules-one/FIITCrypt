package lab1

type KeyScheduler interface {
	GenerateRoundKeys(key []byte) ([][]byte, error)
}

type RoundFunction interface {
	Apply(block []byte, roundKey []byte) ([]byte, error)
}

type BlockCipher interface {
	SetKey(key []byte) error
	EncryptBlock(plaintext []byte) ([]byte, error)
	DecryptBlock(ciphertext []byte) ([]byte, error)
	BlockSize() int
}
