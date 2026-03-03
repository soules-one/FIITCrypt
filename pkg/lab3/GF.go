package lab3

import (
	"errors"
	"sync"
)

var ErrNotIrreducible = errors.New("polynomial is not irreducible")

func Add(a, b byte) byte {
	return a ^ b
}

func MultiplyByMod(a, b, mod byte) byte {
	var result byte
	for range 8 {
		if b&1 == 1 {
			result ^= a
		}
		if a&0x80 == 0x80 {
			a = (a << 1) ^ mod
		} else {
			a <<= 1
		}
		b >>= 1
	}
	return result
}

func Inverse(poly, mod byte) byte {
	return binaryPower(poly, 254, mod)
}

func binaryPower(poly byte, power int, mod byte) byte {
	res := byte(1)
	for power != 0 {
		if power&1 == 1 {
			res = MultiplyByMod(res, poly, mod)
		}
		poly = MultiplyByMod(poly, poly, mod)
		power >>= 1
	}
	return res
}

func MultiplyByModSafe(a, b, mod byte) (byte, error) {
	fullPoly := 0x100 | int(mod)
	if !IsIrreducible(fullPoly, 8) {
		return 0, ErrNotIrreducible
	}
	return MultiplyByMod(a, b, mod), nil
}

func InverseSafe(poly, mod byte) (byte, error) {
	fullPoly := 0x100 | int(mod)
	if !IsIrreducible(fullPoly, 8) {
		return 0, ErrNotIrreducible
	}
	return Inverse(poly, mod), nil
}

func getDegree(poly int) int {
	if poly == 0 {
		return -1
	}
	degree := 0
	temp := poly
	for temp > 1 {
		temp >>= 1
		degree++
	}
	return degree
}

func ModuloPolynomials(a, b int) int {
	if a == 0 {
		return 0
	}

	dividendDegree := getDegree(a)
	divisorDegree := getDegree(b)

	for dividendDegree >= divisorDegree {
		shift := dividendDegree - divisorDegree
		alignedDivisor := b << shift
		a ^= alignedDivisor
		dividendDegree = getDegree(a)
	}

	return a
}

func DividePolynomials(a, b int) int {
	if b == 0 {
		panic("division by zero polynomial")
	}
	if a == 0 {
		return 0
	}

	dividendDegree := getDegree(a)
	divisorDegree := getDegree(b)
	res := 0

	for dividendDegree >= divisorDegree {
		shift := dividendDegree - divisorDegree
		res |= 1 << shift
		alignedDivisor := b << shift
		a ^= alignedDivisor
		dividendDegree = getDegree(a)
	}

	return res
}

func Factorize(poly int) []int {
	result := []int{}
	degree := getDegree(poly)
	if degree <= 0 {
		return result
	}

	minDegree := min(degree, 7)

	var irreduciblePolynomials []int
	for i := 1; i <= minDegree; i++ {
		irreduciblePolynomials = append(irreduciblePolynomials, calculateAllIrreducible(i)...)
	}

	for _, irr := range irreduciblePolynomials {
		for ModuloPolynomials(poly, irr) == 0 {
			poly = DividePolynomials(poly, irr)
			result = append(result, irr)
		}
	}

	return result
}

var IrreducibleEightDegree = sync.OnceValue(func() []byte {
	lst := calculateAllIrreducible(8)
	result := make([]byte, len(lst))
	for i := 0; i < len(lst); i++ {
		result[i] = byte(lst[i] & 0xFF)
	}
	return result
})

func IsIrreducible(poly, degree int) bool {
	if degree < 1 {
		return false
	}

	maxCheckValue := 1 << ((degree / 2) + 1)

	for i := 2; i < maxCheckValue; i++ {
		mod := ModuloPolynomials(poly, i)
		if mod == 0 {
			return false
		}
	}
	return true
}

func calculateAllIrreducible(degree int) []int {
	if degree < 1 {
		panic("degree cannot be less than one")
	}

	result := []int{}
	val := 1 << degree
	maxValue := 1 << (degree + 1)

	for val < maxValue {
		if IsIrreducible(val, degree) {
			result = append(result, val)
		}
		val++
	}

	return result
}

func GetAllIrreducible8() []byte {
	return IrreducibleEightDegree()
}
