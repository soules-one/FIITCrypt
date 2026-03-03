package main

import (
	"CRYPTLABS/pkg/camellia"
	"CRYPTLABS/pkg/lab1"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

func main() {
	demonstrateCamelliaSimple()

}

func encryptFileCamellia(inputFile, outputFile string, key []byte, cm lab1.CipherMode, pm lab1.PaddingMode) ([]byte, error) {
	cipher := camellia.NewCamelliaCipher()
	if err := cipher.SetKey(key); err != nil {
		return nil, fmt.Errorf("ошибка установки ключа: %w", err)
	}

	blockSize := cipher.BlockSize()
	var iv []byte
	if cm != lab1.ECB {
		iv = make([]byte, blockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, fmt.Errorf("ошибка генерации IV: %w", err)
		}
	}

	ctx, err := lab1.NewCipherContext(cipher, key, cm, pm, iv)
	if err != nil {
		return nil, fmt.Errorf("ошибка создания контекста: %w", err)
	}

	plaintext, err := os.ReadFile(inputFile)
	if err != nil {
		return nil, fmt.Errorf("ошибка чтения файла: %w", err)
	}

	ciphertext, err := ctx.Encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("ошибка шифрования: %w", err)
	}

	dst, err := os.Create(outputFile)
	if err != nil {
		return nil, fmt.Errorf("ошибка создания файла: %w", err)
	}
	defer dst.Close()

	if iv != nil {
		if _, err := dst.Write(iv); err != nil {
			return nil, fmt.Errorf("ошибка записи IV: %w", err)
		}
	}

	if _, err := dst.Write(ciphertext); err != nil {
		return nil, fmt.Errorf("ошибка записи шифротекста: %w", err)
	}

	return iv, nil
}

func decryptFileCamellia(inputFile, outputFile string, key, ivIn []byte, cm lab1.CipherMode, pm lab1.PaddingMode) error {
	cipher := camellia.NewCamelliaCipher()
	if err := cipher.SetKey(key); err != nil {
		return fmt.Errorf("ошибка установки ключа: %w", err)
	}

	src, err := os.Open(inputFile)
	if err != nil {
		return fmt.Errorf("ошибка открытия файла: %w", err)
	}
	defer src.Close()

	blockSize := cipher.BlockSize()
	var iv []byte
	if cm != lab1.ECB {
		iv = make([]byte, blockSize)
		if _, err := io.ReadFull(src, iv); err != nil {
			return fmt.Errorf("ошибка чтения IV: %w", err)
		}
	} else {
		iv = ivIn
	}

	ctx, err := lab1.NewCipherContext(cipher, key, cm, pm, iv)
	if err != nil {
		return fmt.Errorf("ошибка создания контекста: %w", err)
	}

	ciphertext, err := io.ReadAll(src)
	if err != nil {
		return fmt.Errorf("ошибка чтения шифротекста: %w", err)
	}

	plaintext, err := ctx.Decrypt(ciphertext)
	if err != nil {
		return fmt.Errorf("ошибка дешифрования: %w", err)
	}

	if err := os.WriteFile(outputFile, plaintext, 0644); err != nil {
		return fmt.Errorf("ошибка записи дешифрованного файла: %w", err)
	}

	return nil
}

func getTestFiles() []string {
	files := []string{
		"testdata/logo.jpg",
		"testdata/music.mp3",
		"testdata/document.pdf",
	}
	var existing []string
	for _, file := range files {
		if _, err := os.Stat(file); err == nil {
			existing = append(existing, file)
		}
	}
	return existing
}

func cleanupCamelliaFiles() {
	patterns := []string{
		"testdata/camellia_encrypted_*.enc",
		"testdata/camellia_decrypted_*",
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, file := range matches {
			os.Remove(file)
		}
	}
}

func demonstrateCamelliaSimple() {
	keySize := 16
	cipherMode := lab1.CBC
	paddingMode := lab1.PKCS7

	fmt.Printf("=== Демонстрация Camellia ===\n")
	fmt.Printf("Конфигурация: Key=%d бит, Mode=%s, Padding=%s\n\n",
		keySize*8, "CBC", "PKCS7")

	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		log.Fatalf("Ошибка генерации ключа: %v", err)
	}
	fmt.Printf("Ключ: %X\n\n", key)

	testFiles := getTestFiles()
	if len(testFiles) == 0 {
		log.Println("Тестовые файлы не найдены в testdata/")
		return
	}

	successCount := 0
	for _, file := range testFiles {
		fmt.Printf("Файл: %s\n", filepath.Base(file))

		basename := filepath.Base(file)
		ext := filepath.Ext(basename)
		nameOnly := basename[:len(basename)-len(ext)]

		encFile := fmt.Sprintf("testdata/camellia_encrypted_%s.enc", nameOnly)
		decFile := fmt.Sprintf("testdata/camellia_decrypted_%s%s", nameOnly, ext)

		iv, err := encryptFileCamellia(file, encFile, key, cipherMode, paddingMode)
		if err != nil {
			fmt.Printf("  [FAIL] Шифрование: %v\n\n", err)
			continue
		}
		fmt.Printf("  [OK] Зашифровано %s\n", encFile)

		if err := decryptFileCamellia(encFile, decFile, key, iv, cipherMode, paddingMode); err != nil {
			fmt.Printf("  [FAIL] Дешифрование: %v\n\n", err)
			continue
		}
		fmt.Printf("  [OK] Дешифровано %s\n", decFile)

		originalData, _ := os.ReadFile(file)
		decryptedData, _ := os.ReadFile(decFile)

		if bytes.Equal(originalData, decryptedData) {
			fmt.Printf("  [OK] Проверка пройдена (%d байт)\n", len(originalData))
			successCount++
		} else {
			fmt.Printf("  [FAIL] Файлы не совпадают! Original: %d bytes, Decrypted: %d bytes\n",
				len(originalData), len(decryptedData))
		}
		fmt.Println()
	}

	fmt.Printf("Итого: %d/%d файлов успешно обработано\n", successCount, len(testFiles))

}
