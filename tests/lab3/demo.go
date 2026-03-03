package main

import (
	"CRYPTLABS/pkg/lab1"
	"CRYPTLABS/pkg/lab3"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

func main() {
	demonstrate()
}

func testFileEncryption(inputFile, configName string, blockSize int, key []byte, cm lab1.CipherMode, pm lab1.PaddingMode) {
	fmt.Printf("  Обработка файла: %s\n", inputFile)
	basename := filepath.Base(inputFile)
	ext := filepath.Ext(basename)
	nameOnly := basename[:len(basename)-len(ext)]

	encFile := fmt.Sprintf("testdata/encrypted_%s_%s.enc", configName, nameOnly)
	decFile := fmt.Sprintf("testdata/decrypted_%s_%s%s", configName, nameOnly, ext)

	// Шифрование
	iv, err := encryptFile(inputFile, encFile, blockSize, key, cm, pm)
	if err != nil {
		fmt.Printf("    [FAIL] Ошибка шифрования: %v\n", err)
		return
	}
	fmt.Printf("    [OK] Файл зашифрован в %s\n", encFile)

	// Дешифрование
	if err := decryptFile(encFile, decFile, blockSize, key, iv, cm, pm); err != nil {
		fmt.Printf("    [FAIL] Ошибка дешифрования: %v\n", err)
		return
	}
	fmt.Printf("    [OK] Файл дешифрован в %s\n", decFile)

	// Проверка
	originalData, _ := os.ReadFile(inputFile)
	decryptedData, _ := os.ReadFile(decFile)
	if bytes.Equal(originalData, decryptedData) {
		fmt.Println("    [OK] Контрольные суммы совпадают.")
	} else {
		fmt.Printf("    [FAIL] Контрольные суммы не совпадают! Original: %d bytes, Decrypted: %d bytes\n", len(originalData), len(decryptedData))
	}
}

func encryptFile(inputFile, outputFile string, blockSize int, key []byte, cm lab1.CipherMode, pm lab1.PaddingMode) ([]byte, error) {
	cipher, err := lab3.NewRijndaelCipher(blockSize, len(key), 0x1B)
	if err != nil {
		return nil, fmt.Errorf("ошибка создания шифра: %w", err)
	}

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

func decryptFile(inputFile, outputFile string, blockSize int, key, ivIn []byte, cm lab1.CipherMode, pm lab1.PaddingMode) error {
	src, err := os.Open(inputFile)
	if err != nil {
		return fmt.Errorf("ошибка открытия файла: %w", err)
	}
	defer src.Close()

	var iv []byte
	if cm != lab1.ECB {
		iv = make([]byte, blockSize)
		if _, err := io.ReadFull(src, iv); err != nil {
			return fmt.Errorf("ошибка чтения IV: %w", err)
		}
	} else {
		iv = ivIn
	}

	cipher, err := lab3.NewRijndaelCipher(blockSize, len(key), 0x1B)
	if err != nil {
		return fmt.Errorf("ошибка создания шифра: %w", err)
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

func cleanupFiles() {
	patterns := []string{
		"testdata/encrypted_Rijndael_*.enc",
		"testdata/decrypted_Rijndael_*",
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, file := range matches {
			os.Remove(file)
		}
	}
}

func demonstrate() {
	blockSize := 16
	keySize := 16
	cipherMode := lab1.CBC
	paddingMode := lab1.PKCS7

	fmt.Printf("Конфигурация: Block=%d, Key=%d, Mode=%s, Padding=%s\n\n",
		blockSize, keySize, "CBC", "PKCS7")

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

		basename := filepath.Base(file)
		ext := filepath.Ext(basename)
		nameOnly := basename[:len(basename)-len(ext)]

		encFile := fmt.Sprintf("testdata/rijndael_encrypted_%s.enc", nameOnly)
		decFile := fmt.Sprintf("testdata/rijndael_decrypted_%s%s", nameOnly, ext)

		iv, err := encryptFile(file, encFile, blockSize, key, cipherMode, paddingMode)
		if err != nil {
			fmt.Printf("  [FAIL] Шифрование: %v\n\n", err)
			continue
		}
		fmt.Printf("  [OK] Зашифровано %s\n", encFile)

		if err := decryptFile(encFile, decFile, blockSize, key, iv, cipherMode, paddingMode); err != nil {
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

	fmt.Printf(" Итого: %d/%d файлов успешно обработано \n", successCount, len(testFiles))
}
