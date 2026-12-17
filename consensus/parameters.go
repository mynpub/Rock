// Package consensus implements draft Rock consensus rules for the separate
// experimental UTXO testnet. The older v2 prototype does not use this package.
package consensus

import (
	"errors"
	"math/big"
)

const (
	HalvingInterval  = uint64(210000)
	RetargetInterval = uint64(2016)
	TargetTimespan   = uint64(14 * 24 * 60 * 60)
	MainnetBits      = uint32(0x1e02cbd3)
	MaxTargetBits    = uint32(0x2100ffff)
)

var errInvalidTarget = errors.New("invalid or noncanonical proof-of-work target")

func unitsPerRock() *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)
}

// SupplyCap returns the maximum supply in indivisible units.
func SupplyCap() *big.Int {
	return new(big.Int).Mul(big.NewInt(210000000000000), unitsPerRock())
}

// Subsidy returns the maximum block subsidy in indivisible units.
// Genesis at height zero has no subsidy.
func Subsidy(height uint64) *big.Int {
	if height == 0 {
		return new(big.Int)
	}
	initial := new(big.Int).Mul(big.NewInt(500000000), unitsPerRock())
	halvings := (height - 1) / HalvingInterval
	if halvings >= uint64(initial.BitLen()) {
		return new(big.Int)
	}
	return initial.Rsh(initial, uint(halvings))
}

// Maturity returns the number of blocks a coinbase output must wait.
// The value is determined by the output's creation height.
func Maturity(height uint64) uint64 {
	if height/144 >= 43 {
		return 4320
	}
	return 100 * (1 + height/144)
}

// Mature reports whether a coinbase created at creationHeight can be spent
// in the block at spendingHeight, without overflowing height arithmetic.
func Mature(creationHeight, spendingHeight uint64) bool {
	return spendingHeight >= creationHeight &&
		spendingHeight-creationHeight >= Maturity(creationHeight)
}

// Compact converts a positive, at-most-256-bit target to Bitcoin compact form.
// Compact encoding rounds down if the target cannot be represented exactly.
func Compact(target *big.Int) (uint32, error) {
	if target == nil || target.Sign() <= 0 || target.BitLen() > 256 {
		return 0, errInvalidTarget
	}
	size := uint((target.BitLen() + 7) / 8)
	mantissa := new(big.Int).Set(target)
	if size <= 3 {
		mantissa.Lsh(mantissa, 8*(3-size))
	} else {
		mantissa.Rsh(mantissa, 8*(size-3))
	}
	word := uint32(mantissa.Uint64())
	if word&0x00800000 != 0 {
		word >>= 8
		size++
	}
	return uint32(size)<<24 | word, nil
}

// Target decodes a canonical positive compact target no greater than the
// network's proof-of-work limit.
func Target(bits uint32) (*big.Int, error) {
	size := uint(bits >> 24)
	word := bits & 0x007fffff
	if bits&0x00800000 != 0 || word == 0 {
		return nil, errInvalidTarget
	}
	target := new(big.Int).SetUint64(uint64(word))
	if size <= 3 {
		target.Rsh(target, 8*(3-size))
	} else {
		target.Lsh(target, 8*(size-3))
	}
	if target.Sign() <= 0 || target.BitLen() > 256 {
		return nil, errInvalidTarget
	}
	encoded, err := Compact(target)
	if err != nil || encoded != bits {
		return nil, errInvalidTarget
	}
	limit := new(big.Int).Lsh(big.NewInt(0xffff), 240)
	if target.Cmp(limit) > 0 {
		return nil, errInvalidTarget
	}
	return target, nil
}

// Retarget applies the clamped Bitcoin-style adjustment to the previous
// period's target. first and last are the period boundary timestamps.
func Retarget(previousBits uint32, first, last uint64) (uint32, error) {
	target, err := Target(previousBits)
	if err != nil {
		return 0, err
	}
	elapsed := uint64(0)
	if last > first {
		elapsed = last - first
	}
	if elapsed < TargetTimespan/4 {
		elapsed = TargetTimespan / 4
	} else if elapsed > TargetTimespan*4 {
		elapsed = TargetTimespan * 4
	}
	target.Mul(target, new(big.Int).SetUint64(elapsed))
	target.Div(target, new(big.Int).SetUint64(TargetTimespan))
	if target.Sign() == 0 {
		target.SetUint64(1)
	}
	limit, _ := Target(MaxTargetBits)
	if target.Cmp(limit) > 0 {
		target.Set(limit)
	}
	return Compact(target)
}

// Work returns floor(2^256 / (target + 1)).
func Work(bits uint32) (*big.Int, error) {
	target, err := Target(bits)
	if err != nil {
		return nil, err
	}
	numerator := new(big.Int).Lsh(big.NewInt(1), 256)
	return numerator.Div(numerator, target.Add(target, big.NewInt(1))), nil
}

// MeetsTarget interprets a RandomX hash as a little-endian integer.
func MeetsTarget(hash [32]byte, bits uint32) (bool, error) {
	target, err := Target(bits)
	if err != nil {
		return false, err
	}
	var reversed [32]byte
	for i := range hash {
		reversed[len(hash)-1-i] = hash[i]
	}
	return new(big.Int).SetBytes(reversed[:]).Cmp(target) <= 0, nil
}

// KeyBlockHeight returns the height of the RandomX key block for a
// non-genesis block. Genesis itself uses its separate derived key.
func KeyBlockHeight(height uint64) (uint64, error) {
	if height == 0 {
		return 0, errors.New("genesis does not use a key block")
	}
	if height < 2112 {
		return 0, nil
	}
	return ((height - 64) / 2048) * 2048, nil
}
