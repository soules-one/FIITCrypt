package dh

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// DHParameters содержит параметры протокола Диффи-Хеллмана
type DHParameters struct {
	Prime     *big.Int // Простое число p
	Generator *big.Int // Генератор g
	BitSize   int      // Размер в битах
}

// GenerateSafePrime генерирует безопасное простое число (Sophie Germain prime)
// p такое что p и (p-1)/2 оба простые
func GenerateSafePrime(bits int) (*big.Int, error) {
	if bits < 256 {
		return nil, errors.New("размер ключа должен быть не менее 256 бит")
	}

	for {
		// Генерируем кандидата p
		p, err := rand.Prime(rand.Reader, bits)
		if err != nil {
			return nil, fmt.Errorf("ошибка генерации простого числа: %w", err)
		}

		// Проверяем что q = (p-1)/2 тоже простое
		q := new(big.Int).Sub(p, big.NewInt(1))
		q.Div(q, big.NewInt(2))

		if q.ProbablyPrime(20) {
			return p, nil
		}
	}
}

// FindGenerator находит генератор для группы по модулю prime
func FindGenerator(prime *big.Int) (*big.Int, error) {
	// Пробуем g = 2
	g := big.NewInt(2)

	pMinus1 := new(big.Int).Sub(prime, big.NewInt(1))
	exp := new(big.Int).Div(pMinus1, big.NewInt(2))
	result := new(big.Int).Exp(g, exp, prime)

	if result.Cmp(big.NewInt(1)) != 0 {
		return g, nil
	}

	// Пробуем другие значения
	for i := int64(3); i < 100; i++ {
		g = big.NewInt(i)
		result = new(big.Int).Exp(g, exp, prime)
		if result.Cmp(big.NewInt(1)) != 0 {
			return g, nil
		}
	}

	return nil, errors.New("не удалось найти генератор")
}

// NewDHParameters создаёт новые параметры DH с заданным размером
func NewDHParameters(bits int) (*DHParameters, error) {
	prime, err := GenerateSafePrime(bits)
	if err != nil {
		return nil, fmt.Errorf("ошибка генерации простого числа: %w", err)
	}

	generator, err := FindGenerator(prime)
	if err != nil {
		return nil, fmt.Errorf("ошибка поиска генератора: %w", err)
	}

	return &DHParameters{
		Prime:     prime,
		Generator: generator,
		BitSize:   bits,
	}, nil
}

// GeneratePrivateKey генерирует приватный ключ для данных параметров
func (params *DHParameters) GeneratePrivateKey() (*big.Int, error) {
	// Приватный ключ должен быть в диапазоне [2, p-2]
	max := new(big.Int).Sub(params.Prime, big.NewInt(2))
	privateKey, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, fmt.Errorf("ошибка генерации приватного ключа: %w", err)
	}

	privateKey.Add(privateKey, big.NewInt(2))
	return privateKey, nil
}

// ComputePublicKey вычисляет публичный ключ: g^privateKey mod p
func (params *DHParameters) ComputePublicKey(privateKey *big.Int) *big.Int {
	return new(big.Int).Exp(params.Generator, privateKey, params.Prime)
}

// ComputeSharedSecret вычисляет общий секрет
func (params *DHParameters) ComputeSharedSecret(myPrivateKey, otherPublicKey *big.Int) (*big.Int, error) {
	// Проверка валидности публичного ключа
	if otherPublicKey.Cmp(big.NewInt(1)) <= 0 ||
		otherPublicKey.Cmp(new(big.Int).Sub(params.Prime, big.NewInt(1))) >= 0 {
		return nil, errors.New("некорректный публичный ключ")
	}

	// Вычисляем общий секрет: otherPublicKey^myPrivateKey mod p
	return new(big.Int).Exp(otherPublicKey, myPrivateKey, params.Prime), nil
}
