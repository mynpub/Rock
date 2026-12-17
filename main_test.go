package main

import (
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestVerifyTransaction(t *testing.T) {
	key := secp256k1.PrivKeyFromBytes([]byte{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
	})
	from := address(key.PubKey().SerializeCompressed())
	to := address(secp256k1.PrivKeyFromBytes([]byte{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
	}).PubKey().SerializeCompressed())
	tx, err := signTransaction(key, from, to, 7, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyTransaction(tx); err != nil {
		t.Fatalf("valid transaction rejected: %v", err)
	}
	tx.Amount++
	if err := verifyTransaction(tx); err == nil {
		t.Fatal("modified transaction accepted")
	}
}

func TestApplyTransactionPreventsOverspendAndReplay(t *testing.T) {
	key := secp256k1.PrivKeyFromBytes([]byte{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
	})
	from := address(key.PubKey().SerializeCompressed())
	to := address(secp256k1.PrivKeyFromBytes([]byte{
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
	}).PubKey().SerializeCompressed())
	tx, err := signTransaction(key, from, to, 7, 1)
	if err != nil {
		t.Fatal(err)
	}

	balances := map[string]int64{from: 6}
	nonces := make(map[string]uint64)
	if err := applyTransaction(balances, nonces, tx); err == nil {
		t.Fatal("overspend accepted")
	}
	balances[from] = 7
	if err := applyTransaction(balances, nonces, tx); err != nil {
		t.Fatalf("valid spend rejected: %v", err)
	}
	if err := applyTransaction(balances, nonces, tx); err == nil {
		t.Fatal("replayed transaction accepted")
	}
}

func TestRandomXHashIsDeterministic(t *testing.T) {
	pow, err := NewRandomX()
	if err != nil {
		t.Fatal(err)
	}
	defer pow.Close()
	input := []byte("rock testnet hash")
	if first, second := pow.Hash(input), pow.Hash(input); first != second {
		t.Fatalf("RandomX hash changed for identical input: %x != %x", first, second)
	}
	if pow.Hash([]byte("different input")) == pow.Hash(input) {
		t.Fatal("RandomX returned the same hash for different input")
	}
}
