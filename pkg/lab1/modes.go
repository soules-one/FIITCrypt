package lab1

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"sync"
)

type CipherMode int

const (
	ECB CipherMode = iota
	CBC
	PCBC
	CFB
	OFB
	CTR
	RandomDelta
)

type Mode interface {
	Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error)
	Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error)
}

type ECBMode struct{}

func (m *ECBMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(plaintext)%blockSize != 0 {
		return nil, fmt.Errorf("plaintext length must be multiple of block size")
	}
	ciphertext := make([]byte, len(plaintext))
	numBlocks := len(plaintext) / blockSize
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	for i := 0; i < numBlocks; i++ {
		wg.Add(1)
		go func(blockIdx int) {
			defer wg.Done()
			offset := blockIdx * blockSize
			block := make([]byte, blockSize)
			copy(block, plaintext[offset:offset+blockSize])

			encryptedBlock, err := cipher.EncryptBlock(block)
			if err != nil {
				errOnce.Do(func() {
					firstErr = fmt.Errorf("block %d encryption failed: %w", blockIdx, err)
				})
				return
			}
			copy(ciphertext[offset:offset+blockSize], encryptedBlock)
		}(i)
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	return ciphertext, nil
}

func (m *ECBMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("ciphertext length must be multiple of block size")
	}
	plaintext := make([]byte, len(ciphertext))
	numBlocks := len(ciphertext) / blockSize
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	for i := 0; i < numBlocks; i++ {
		wg.Add(1)
		go func(blockIdx int) {
			defer wg.Done()
			offset := blockIdx * blockSize
			block := make([]byte, blockSize)
			copy(block, ciphertext[offset:offset+blockSize])

			decryptedBlock, err := cipher.DecryptBlock(block)
			if err != nil {
				errOnce.Do(func() {
					firstErr = fmt.Errorf("block %d decryption failed: %w", blockIdx, err)
				})
				return
			}
			copy(plaintext[offset:offset+blockSize], decryptedBlock)
		}(i)
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	return plaintext, nil
}

type CBCMode struct {
	iv []byte
}

func NewCBCMode(iv []byte) *CBCMode {
	return &CBCMode{iv: iv}
}

func (m *CBCMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(plaintext)%blockSize != 0 {
		return nil, fmt.Errorf("plaintext length must be multiple of block size")
	}
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	ciphertext := make([]byte, len(plaintext))
	prevBlock := make([]byte, blockSize)
	copy(prevBlock, m.iv)
	for i := 0; i < len(plaintext); i += blockSize {
		block := make([]byte, blockSize)
		copy(block, plaintext[i:i+blockSize])
		for j := 0; j < blockSize; j++ {
			block[j] ^= prevBlock[j]
		}
		encryptedBlock, err := cipher.EncryptBlock(block)
		if err != nil {
			return nil, err
		}
		copy(ciphertext[i:i+blockSize], encryptedBlock)
		copy(prevBlock, encryptedBlock)
	}
	return ciphertext, nil
}

func (m *CBCMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("ciphertext length must be multiple of block size")
	}
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	plaintext := make([]byte, len(ciphertext))
	prevBlock := make([]byte, blockSize)
	copy(prevBlock, m.iv)
	for i := 0; i < len(ciphertext); i += blockSize {
		block := ciphertext[i : i+blockSize]
		decryptedBlock, err := cipher.DecryptBlock(block)
		if err != nil {
			return nil, err
		}
		for j := 0; j < blockSize; j++ {
			decryptedBlock[j] ^= prevBlock[j]
		}
		copy(plaintext[i:i+blockSize], decryptedBlock)
		copy(prevBlock, block)
	}
	return plaintext, nil
}

type CTRMode struct {
	iv []byte
}

func NewCTRMode(iv []byte) *CTRMode {
	return &CTRMode{iv: iv}
}

func (m *CTRMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	return m.process(cipher, plaintext)
}

func (m *CTRMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	return m.process(cipher, ciphertext)
}

func (m *CTRMode) process(cipher BlockCipher, data []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	output := make([]byte, len(data))
	numBlocks := (len(data) + blockSize - 1) / blockSize
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	for i := 0; i < numBlocks; i++ {
		wg.Add(1)
		go func(blockIdx int) {
			defer wg.Done()

			blockCounter := make([]byte, blockSize)
			copy(blockCounter, m.iv)
			incrementCounterBy(blockCounter, blockIdx)

			encryptedCounter, err := cipher.EncryptBlock(blockCounter)
			if err != nil {
				errOnce.Do(func() {
					firstErr = fmt.Errorf("block counter encryption failed: %w", err)
				})
				return
			}

			offset := blockIdx * blockSize
			end := offset + blockSize
			if end > len(data) {
				end = len(data)
			}

			for j := offset; j < end; j++ {
				output[j] = data[j] ^ encryptedCounter[j-offset]
			}
		}(i)
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	return output, nil
}

func incrementCounterBy(counter []byte, value int) {
	ivBigInt := new(big.Int).SetBytes(counter)
	ivBigInt.Add(ivBigInt, big.NewInt(int64(value)))
	resBytes := ivBigInt.Bytes()

	for i := range counter {
		counter[i] = 0
	}

	if len(resBytes) > 0 {
		if len(resBytes) <= len(counter) {
			copy(counter[len(counter)-len(resBytes):], resBytes)
		} else {
			copy(counter, resBytes[len(resBytes)-len(counter):])
		}
	}
}

type PCBCMode struct {
	iv []byte
}

func NewPCBCMode(iv []byte) *PCBCMode {
	return &PCBCMode{iv: iv}
}

func (m *PCBCMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(plaintext)%blockSize != 0 {
		return nil, fmt.Errorf("plaintext length must be multiple of block size")
	}
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	ciphertext := make([]byte, len(plaintext))
	prevXOR := make([]byte, blockSize)
	copy(prevXOR, m.iv)
	for i := 0; i < len(plaintext); i += blockSize {
		block := make([]byte, blockSize)
		copy(block, plaintext[i:i+blockSize])
		for j := 0; j < blockSize; j++ {
			block[j] ^= prevXOR[j]
		}
		encryptedBlock, err := cipher.EncryptBlock(block)
		if err != nil {
			return nil, err
		}
		copy(ciphertext[i:i+blockSize], encryptedBlock)
		for j := 0; j < blockSize; j++ {
			prevXOR[j] = plaintext[i+j] ^ encryptedBlock[j]
		}
	}
	return ciphertext, nil
}

func (m *PCBCMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("ciphertext length must be multiple of block size")
	}
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	plaintext := make([]byte, len(ciphertext))
	prevXOR := make([]byte, blockSize)
	copy(prevXOR, m.iv)
	for i := 0; i < len(ciphertext); i += blockSize {
		block := ciphertext[i : i+blockSize]
		decryptedBlock, err := cipher.DecryptBlock(block)
		if err != nil {
			return nil, err
		}
		for j := 0; j < blockSize; j++ {
			decryptedBlock[j] ^= prevXOR[j]
		}
		copy(plaintext[i:i+blockSize], decryptedBlock)
		for j := 0; j < blockSize; j++ {
			prevXOR[j] = decryptedBlock[j] ^ block[j]
		}
	}
	return plaintext, nil
}

type CFBMode struct {
	iv []byte
}

func NewCFBMode(iv []byte) *CFBMode {
	return &CFBMode{iv: iv}
}

func (m *CFBMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	ciphertext := make([]byte, len(plaintext))
	prevBlock := make([]byte, blockSize)
	copy(prevBlock, m.iv)
	for i := 0; i < len(plaintext); i += blockSize {
		encryptedBlock, err := cipher.EncryptBlock(prevBlock)
		if err != nil {
			return nil, err
		}
		end := i + blockSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		currentSize := end - i
		for j := 0; j < currentSize; j++ {
			ciphertext[i+j] = plaintext[i+j] ^ encryptedBlock[j]
		}
		if currentSize == blockSize {
			copy(prevBlock, ciphertext[i:i+blockSize])
		} else {
			copy(prevBlock, ciphertext[i:end])
		}
	}
	return ciphertext, nil
}

func (m *CFBMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	plaintext := make([]byte, len(ciphertext))
	prevBlock := make([]byte, blockSize)
	copy(prevBlock, m.iv)
	for i := 0; i < len(ciphertext); i += blockSize {
		encryptedBlock, err := cipher.EncryptBlock(prevBlock)
		if err != nil {
			return nil, err
		}
		end := i + blockSize
		if end > len(ciphertext) {
			end = len(ciphertext)
		}
		currentSize := end - i
		for j := 0; j < currentSize; j++ {
			plaintext[i+j] = ciphertext[i+j] ^ encryptedBlock[j]
		}
		if currentSize == blockSize {
			copy(prevBlock, ciphertext[i:i+blockSize])
		} else {
			copy(prevBlock, ciphertext[i:end])
		}
	}
	return plaintext, nil
}

type OFBMode struct {
	iv []byte
}

func NewOFBMode(iv []byte) *OFBMode {
	return &OFBMode{iv: iv}
}

func (m *OFBMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	return m.process(cipher, plaintext)
}

func (m *OFBMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	return m.process(cipher, ciphertext)
}

func (m *OFBMode) process(cipher BlockCipher, data []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	output := make([]byte, len(data))
	feedback := make([]byte, blockSize)
	copy(feedback, m.iv)
	for i := 0; i < len(data); i += blockSize {
		encryptedFeedback, err := cipher.EncryptBlock(feedback)
		if err != nil {
			return nil, err
		}
		end := i + blockSize
		if end > len(data) {
			end = len(data)
		}
		for j := i; j < end; j++ {
			output[j] = data[j] ^ encryptedFeedback[j-i]
		}
		copy(feedback, encryptedFeedback)
	}
	return output, nil
}

type RandomDeltaMode struct {
	iv    []byte
	delta []byte
}

func NewRandomDeltaMode(iv []byte) (*RandomDeltaMode, error) {

	delta := make([]byte, len(iv))
	_, err := rand.Read(delta)
	if err != nil {
		return nil, fmt.Errorf("failed to generate random delta: %w", err)
	}

	return &RandomDeltaMode{
		iv:    iv,
		delta: delta,
	}, nil
}

func NewRandomDeltaModeWithDelta(iv []byte, delta []byte) (*RandomDeltaMode, error) {
	if len(iv) != len(delta) {
		return nil, fmt.Errorf("IV and delta must have same length")
	}
	return &RandomDeltaMode{
		iv:    iv,
		delta: delta,
	}, nil
}

func (m *RandomDeltaMode) GetDelta() []byte {
	deltaCopy := make([]byte, len(m.delta))
	copy(deltaCopy, m.delta)
	return deltaCopy
}

func (m *RandomDeltaMode) Encrypt(cipher BlockCipher, plaintext []byte) ([]byte, error) {
	return m.process(cipher, plaintext)
}

func (m *RandomDeltaMode) Decrypt(cipher BlockCipher, ciphertext []byte) ([]byte, error) {
	return m.process(cipher, ciphertext)
}

func (m *RandomDeltaMode) process(cipher BlockCipher, data []byte) ([]byte, error) {
	blockSize := cipher.BlockSize()
	if len(m.iv) != blockSize {
		return nil, fmt.Errorf("IV length must equal block size")
	}
	if len(m.delta) != blockSize {
		return nil, fmt.Errorf("delta length must equal block size")
	}

	output := make([]byte, len(data))
	numBlocks := (len(data) + blockSize - 1) / blockSize

	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	for i := 0; i < numBlocks; i++ {
		wg.Add(1)
		go func(blockIdx int) {
			defer wg.Done()

			blockCounter := make([]byte, blockSize)
			copy(blockCounter, m.iv)

			if blockIdx > 0 {

				scaledDelta := multiplyBytes(m.delta, blockIdx)
				addBytes(blockCounter, scaledDelta)
			}

			encryptedCounter, err := cipher.EncryptBlock(blockCounter)
			if err != nil {
				errOnce.Do(func() {
					firstErr = fmt.Errorf("block counter encryption failed: %w", err)
				})
				return
			}

			offset := blockIdx * blockSize
			end := offset + blockSize
			if end > len(data) {
				end = len(data)
			}

			for j := offset; j < end; j++ {
				output[j] = data[j] ^ encryptedCounter[j-offset]
			}
		}(i)
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	return output, nil
}

func multiplyBytes(b []byte, scalar int) []byte {
	bInt := new(big.Int).SetBytes(b)
	bInt.Mul(bInt, big.NewInt(int64(scalar)))

	result := make([]byte, len(b))
	resBytes := bInt.Bytes()

	if len(resBytes) > 0 {
		if len(resBytes) <= len(result) {
			copy(result[len(result)-len(resBytes):], resBytes)
		} else {

			copy(result, resBytes[len(resBytes)-len(result):])
		}
	}

	return result
}

func addBytes(a, b []byte) {
	aInt := new(big.Int).SetBytes(a)
	bInt := new(big.Int).SetBytes(b)
	aInt.Add(aInt, bInt)

	resBytes := aInt.Bytes()

	for i := range a {
		a[i] = 0
	}

	if len(resBytes) > 0 {
		if len(resBytes) <= len(a) {
			copy(a[len(a)-len(resBytes):], resBytes)
		} else {
			copy(a, resBytes[len(resBytes)-len(a):])
		}
	}
}

func GenerateIV(size int) ([]byte, error) {
	iv := make([]byte, size)
	_, err := rand.Read(iv)
	if err != nil {
		return nil, fmt.Errorf("failed to generate IV: %w", err)
	}
	return iv, err
}
