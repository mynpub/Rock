package consensus

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestRejectInvalidUTXOStateAndValueTotals(t *testing.T) {
	key, pub := testPrivateKey(1)
	genesis := sha256.Sum256([]byte("network"))
	point := Outpoint{Index: 1}
	prev := Output{Value: testAmount(100), Key: pub}
	tx := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: point}},
		Outputs: []Output{{Value: testAmount(99), Key: pub}},
	}
	signInputs(t, &tx, []Output{prev}, []*btcec.PrivateKey{key}, genesis)
	if _, err := ValidateTransaction(tx, map[Outpoint]Coin{point: {Output: prev, Height: 6}}, 5, genesis); err == nil {
		t.Fatal("accepted input from a future block")
	}
	missing := map[Outpoint]Coin{}
	if _, err := ValidateTransaction(tx, missing, 5, genesis); err == nil {
		t.Fatal("accepted missing UTXO")
	}
	tooLarge := new(big.Int).Add(SupplyCap(), big.NewInt(1)).Bytes()
	for i := range tooLarge {
		tx.Outputs[0].Value[i] = tooLarge[len(tooLarge)-1-i]
	}
	if _, err := EncodeTransaction(tx); err == nil {
		t.Fatal("accepted an individual amount above the cap")
	}
}
