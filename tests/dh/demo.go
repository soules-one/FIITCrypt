package main

import (
	"CRYPTLABS/pkg/dh"
	"CRYPTLABS/pkg/lab1"
	"CRYPTLABS/pkg/lab3"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
)

func main() {
	fmt.Println("Демонстрация протокола Диффи-Хеллмана\n")

	params, err := dh.NewDHParameters(512)
	if err != nil {
		log.Fatalf("Ошибка генерации параметров: %v", err)
	}

	fmt.Printf("Простое число p: %s\n", formatBigInt(params.Prime, 80))
	fmt.Printf("Генератор g: %s\n\n", params.Generator.String())

	alice, err := dh.NewParty("Алиса", params)
	if err != nil {
		log.Fatalf("Ошибка создания Алисы: %v", err)
	}

	bob, err := dh.NewParty("Боб", params)
	if err != nil {
		log.Fatalf("Ошибка создания Боба: %v", err)
	}

	fmt.Printf("Алиса - приватный ключ: %s\n", formatBigInt(alice.Keys.PrivateKey, 80))
	fmt.Printf("Алиса - публичный ключ: %s\n", formatBigInt(alice.Keys.PublicKey, 80))
	fmt.Printf("Боб - приватный ключ: %s\n", formatBigInt(bob.Keys.PrivateKey, 80))
	fmt.Printf("Боб - публичный ключ: %s\n\n", formatBigInt(bob.Keys.PublicKey, 80))

	if err := alice.ExchangeKeys(bob.Keys.PublicKey); err != nil {
		log.Fatalf("Ошибка обмена ключами (Алиса): %v", err)
	}

	if err := bob.ExchangeKeys(alice.Keys.PublicKey); err != nil {
		log.Fatalf("Ошибка обмена ключами (Боб): %v", err)
	}

	if alice.SharedKey.Cmp(bob.SharedKey) == 0 {
		fmt.Printf("Общий секрет: %s\n\n", formatBigInt(alice.SharedKey, 80))
	} else {
		log.Fatal("Ошибка: общие секреты не совпадают")
	}
	demonstrate(alice)
}

func demonstrate(party *dh.Party) {
	fmt.Println("\n=== Шифрование с Rijndael (AES-256) ===")

	key := party.DeriveKey(32)
	fmt.Printf("Ключ Rijndael (256 бит): %s\n", hex.EncodeToString(key))

	cipher, err := lab3.NewRijndaelCipher(16, 32, 0x1B)
	if err != nil {
		log.Fatalf("Ошибка создания шифра: %v", err)
	}

	iv, err := lab1.GenerateIV(cipher.BlockSize())
	if err != nil {
		log.Fatalf("Ошибка генерации IV: %v", err)
	}

	ctx, err := lab1.NewCipherContext(
		cipher,
		key,
		lab1.CBC,
		lab1.PKCS7,
		iv,
	)
	if err != nil {
		log.Fatalf("Ошибка создания контекста: %v", err)
	}

	originalMessage := "Секретное сообщение для Rijndael через Диффи-Хеллмана!"
	fmt.Printf("\nИсходное сообщение: %s\n", originalMessage)

	ciphertext, err := ctx.Encrypt([]byte(originalMessage))
	if err != nil {
		log.Fatalf("Ошибка шифрования: %v", err)
	}
	fmt.Printf("Зашифрованное: %s\n", hex.EncodeToString(ciphertext))

	decrypted, err := ctx.Decrypt(ciphertext)
	if err != nil {
		log.Fatalf("Ошибка расшифровки: %v", err)
	}
	fmt.Printf("Расшифрованное: %s\n", string(decrypted))

	if string(decrypted) == originalMessage {
		fmt.Println("[OK] Rijndael: Расшифровка успешна")
	}
}

func formatBigInt(num *big.Int, maxLen int) string {
	str := num.String()
	if len(str) > maxLen {
		return str[:maxLen/2] + "..." + str[len(str)-maxLen/2:]
	}
	return str
}
