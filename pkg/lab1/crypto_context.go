package lab1

import (
	"fmt"
	"os"
)

type CipherResult struct {
	Data []byte
	Err  error
}

type CipherContext struct {
	cipher      BlockCipher
	mode        Mode
	paddingMode PaddingMode
	cipherMode  CipherMode
}

func isStreamMode(m CipherMode) bool {
	switch m {
	case CFB, OFB, CTR:
		return true
	default:
		return false
	}
}

func NewCipherContext(
	cipher BlockCipher,
	key []byte,
	cipherMode CipherMode,
	paddingMode PaddingMode,
	iv []byte,
	params ...interface{},
) (*CipherContext, error) {

	if err := cipher.SetKey(key); err != nil {
		return nil, fmt.Errorf("failed to set key: %w", err)
	}

	var mode Mode
	switch cipherMode {
	case ECB:
		mode = &ECBMode{}
	case CBC:
		if iv == nil {
			return nil, fmt.Errorf("CBC mode requires IV")
		}
		mode = NewCBCMode(iv)
	case PCBC:
		if iv == nil {
			return nil, fmt.Errorf("PCBC mode requires IV")
		}
		mode = NewPCBCMode(iv)
	case CFB:
		if iv == nil {
			return nil, fmt.Errorf("CFB mode requires IV")
		}
		mode = NewCFBMode(iv)
	case OFB:
		if iv == nil {
			return nil, fmt.Errorf("OFB mode requires IV")
		}
		mode = NewOFBMode(iv)
	case CTR:
		if iv == nil {
			return nil, fmt.Errorf("CTR mode requires IV")
		}
		mode = NewCTRMode(iv)
	case RandomDelta:
		if iv == nil {
			return nil, fmt.Errorf("RandomDelta mode requires IV")
		}
		rdMode, err := NewRandomDeltaMode(iv)
		if err != nil {
			return nil, fmt.Errorf("failed to create RandomDelta mode: %w", err)
		}
		mode = rdMode
	default:
		return nil, fmt.Errorf("unsupported cipher mode: %d", cipherMode)
	}

	return &CipherContext{
		cipher:      cipher,
		mode:        mode,
		paddingMode: paddingMode,
		cipherMode:  cipherMode,
	}, nil
}

func (ctx *CipherContext) Encrypt(plaintext []byte) ([]byte, error) {
	dataToEncrypt := plaintext
	var err error

	if !isStreamMode(ctx.cipherMode) {
		dataToEncrypt, err = Pad(plaintext, ctx.cipher.BlockSize(), ctx.paddingMode)
		if err != nil {
			return nil, fmt.Errorf("padding failed: %w", err)
		}
	}

	ciphertext, err := ctx.mode.Encrypt(ctx.cipher, dataToEncrypt)
	if err != nil {
		return nil, fmt.Errorf("encryption failed: %w", err)
	}

	return ciphertext, nil
}

func (ctx *CipherContext) Decrypt(ciphertext []byte) ([]byte, error) {
	decryptedData, err := ctx.mode.Decrypt(ctx.cipher, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	if !isStreamMode(ctx.cipherMode) {
		plaintext, err := Unpad(decryptedData, ctx.paddingMode)
		if err != nil {
			return nil, fmt.Errorf("unpadding failed: %w", err)
		}
		return plaintext, nil
	}

	return decryptedData, nil
}

func (ctx *CipherContext) EncryptAsync(plaintext []byte) <-chan CipherResult {
	resultChan := make(chan CipherResult, 1)
	go func() {
		defer close(resultChan)
		data, err := ctx.Encrypt(plaintext)
		resultChan <- CipherResult{Data: data, Err: err}
	}()
	return resultChan
}

func (ctx *CipherContext) DecryptAsync(ciphertext []byte) <-chan CipherResult {
	resultChan := make(chan CipherResult, 1)
	go func() {
		defer close(resultChan)
		data, err := ctx.Decrypt(ciphertext)
		resultChan <- CipherResult{Data: data, Err: err}
	}()
	return resultChan
}

func (ctx *CipherContext) EncryptFile(inputPath, outputPath string) error {
	plaintext, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("failed to read input file: %w", err)
	}
	ciphertext, err := ctx.Encrypt(plaintext)
	if err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, ciphertext, 0644); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}
	return nil
}

func (ctx *CipherContext) DecryptFile(inputPath, outputPath string) error {
	ciphertext, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("failed to read input file: %w", err)
	}
	plaintext, err := ctx.Decrypt(ciphertext)
	if err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, plaintext, 0644); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}
	return nil
}

func (ctx *CipherContext) EncryptFileAsync(inputPath, outputPath string) <-chan error {
	errChan := make(chan error, 1)
	go func() {
		defer close(errChan)
		errChan <- ctx.EncryptFile(inputPath, outputPath)
	}()
	return errChan
}

func (ctx *CipherContext) DecryptFileAsync(inputPath, outputPath string) <-chan error {
	errChan := make(chan error, 1)
	go func() {
		defer close(errChan)
		errChan <- ctx.DecryptFile(inputPath, outputPath)
	}()
	return errChan
}
