package main

import (
	"CRYPTLABS/pkg/lab2"
	"CRYPTLABS/pkg/rsabad"
	"fmt"
	"math/big"
	"os"
)

func main() {
	fmt.Println("=== Wiener Attack Test Suite ===")

	failed := false

	if err := TestWienerAttack_Successful(); err != nil {
		fmt.Printf(" TestWienerAttack_Successful FAILED: %v\n\n", err)
		failed = true
	} else {
		fmt.Println(" TestWienerAttack_Successful PASSED\n")
	}

	if err := TestWienerAttack_FailsOnSecureKey(); err != nil {
		fmt.Printf(" TestWienerAttack_FailsOnSecureKey FAILED: %v\n\n", err)
		failed = true
	} else {
		fmt.Println(" TestWienerAttack_FailsOnSecureKey PASSED\n")
	}

	if err := TestWienerAttack_WithExample(); err != nil {
		fmt.Printf(" TestWienerAttack_WithExample FAILED: %v\n\n", err)
		failed = true
	} else {
		fmt.Println(" TestWienerAttack_WithExample PASSED\n")
	}

	if failed {
		fmt.Println("=== TESTS FAILED ===")
		os.Exit(1)
	}

	fmt.Println("=== ALL TESTS PASSED ===")
}

func TestWienerAttack_Successful() error {
	pubKey, privKey, err := rsabad.GenerateWeakKeyPair(512)
	if err != nil {
		return fmt.Errorf("не удалось сгенерировать уязвимый ключ: %v", err)
	}

	attacker := lab2.NewWienerAttacker()
	result, err := attacker.Attack(pubKey.E, pubKey.N)

	if err != nil {
		return fmt.Errorf("атака Винера не удалась: %v", err)
	}

	if result.D.Cmp(privKey.D) != 0 {
		return fmt.Errorf("найденный d не совпадает\nнайдено: %s\nоригинал: %s",
			result.D.String(), privKey.D.String())
	}

	return nil
}

func TestWienerAttack_FailsOnSecureKey() error {
	secureRSAService, err := lab2.NewRSAService(lab2.MillerRabin, 1024, 0.99)
	if err != nil {
		return fmt.Errorf("не удалось создать RSA сервис: %v", err)
	}

	if err := secureRSAService.GenerateNewKeys(); err != nil {
		return fmt.Errorf("не удалось сгенерировать ключ: %v", err)
	}

	pubKey, _ := secureRSAService.GetPublicKey()

	attacker := lab2.NewWienerAttacker()
	_, err = attacker.Attack(pubKey.E, pubKey.N)

	if err == nil {
		return fmt.Errorf("атака не должна работать на защищённом ключе")
	}

	return nil
}

func TestWienerAttack_WithExample() error {
	n := big.NewInt(90581)
	e := big.NewInt(17993)
	expectedD := big.NewInt(5)

	attacker := lab2.NewWienerAttacker()
	result, err := attacker.Attack(e, n)

	if err != nil {
		return fmt.Errorf("атака на примере не удалась: %v", err)
	}

	if result.D.Cmp(expectedD) != 0 {
		return fmt.Errorf("найденный d не совпадает\nожидалось: %s\nнайдено: %s",
			expectedD.String(), result.D.String())
	}

	return nil
}
