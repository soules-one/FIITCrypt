package dh

import (
	"crypto/sha256"
	"fmt"
	"math/big"
)

// KeyPair содержит пару ключей DH
type KeyPair struct {
	PrivateKey *big.Int
	PublicKey  *big.Int
}

// Party представляет участника обмена ключами
type Party struct {
	Name      string
	Params    *DHParameters
	Keys      *KeyPair
	SharedKey *big.Int
}

// NewParty создаёт нового участника с заданными параметрами
func NewParty(name string, params *DHParameters) (*Party, error) {
	privateKey, err := params.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("ошибка создания участника: %w", err)
	}

	publicKey := params.ComputePublicKey(privateKey)

	return &Party{
		Name:   name,
		Params: params,
		Keys: &KeyPair{
			PrivateKey: privateKey,
			PublicKey:  publicKey,
		},
	}, nil
}

// ExchangeKeys выполняет обмен ключами с другим участником
func (party *Party) ExchangeKeys(otherPublicKey *big.Int) error {
	sharedSecret, err := party.Params.ComputeSharedSecret(
		party.Keys.PrivateKey,
		otherPublicKey,
	)
	if err != nil {
		return fmt.Errorf("ошибка вычисления общего секрета: %w", err)
	}

	party.SharedKey = sharedSecret
	return nil
}

// GetSharedKeyBytes возвращает общий секрет в виде байтов заданной длины
func (party *Party) GetSharedKeyBytes(length int) []byte {
	if party.SharedKey == nil {
		return nil
	}

	keyBytes := party.SharedKey.Bytes()
	result := make([]byte, length)

	if len(keyBytes) < length {
		// Дополняем нулями слева
		copy(result[length-len(keyBytes):], keyBytes)
	} else {
		// Обрезаем до нужной длины
		copy(result, keyBytes[:length])
	}

	return result
}

// DeriveKey использует SHA-256 для получения ключа из общего секрета
func (party *Party) DeriveKey(keySize int) []byte {
	if party.SharedKey == nil {
		return nil
	}

	// Используем SHA-256 для получения ключа
	sharedBytes := party.SharedKey.Bytes()
	hash := sha256.Sum256(sharedBytes)

	key := make([]byte, keySize)
	copy(key, hash[:keySize])
	return key
}
