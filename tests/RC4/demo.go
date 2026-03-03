package main

import (
	rc4 "CRYPTLABS/pkg/RC4"
	"bytes"
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	cleanupFiles()
	demonstrate()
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
		"testdata/DES3_encrypted_*.enc",
		"testdata/DES3_decrypted_*",
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, file := range matches {
			os.Remove(file)
		}
	}
}

func demonstrate() {

	fmt.Printf("Algo: RC4\n")

	key := make([]byte, 16)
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

		encFile := fmt.Sprintf("testdata/RC4_encrypted_%s.enc", nameOnly)
		decFile := fmt.Sprintf("testdata/RC4_decrypted_%s%s", nameOnly, ext)

		cipher := rc4.New()
		err := cipher.Init(key)
		if err != nil {
			fmt.Printf("  [FAIL] Инициализация: %v\n\n", err)
			continue
		}

		err = cipher.ProcessFile(file, encFile)
		if err != nil {
			fmt.Printf("  [FAIL] Шифрование: %v\n\n", err)
			continue
		}
		fmt.Printf("  [OK] Зашифровано %s\n", encFile)

		cipher = rc4.New()
		cipher.Init(key)

		if err = cipher.ProcessFile(encFile, decFile); err != nil {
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
