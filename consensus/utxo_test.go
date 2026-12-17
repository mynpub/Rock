package consensus

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestApplySameBlockSwapAtomically(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	bob, bobKey := testPrivateKey(2)
	genesis := sha256.Sum256([]byte("network"))
	secret := [32]byte{8}
	funding := Outpoint{Index: 7}
	input := Output{Value: testAmount(100), Key: aliceKey}
	view := map[Outpoint]Coin{funding: {Output: input, Height: 1}}
	lock := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: funding}},
		Outputs: []Output{{Value: testAmount(90), Kind: Hashlock, Key: bobKey, RefundKey: aliceKey, Hash: sha256.Sum256(secret[:]), Expiry: 10}},
	}
	signInputs(t, &lock, []Output{input}, []*btcec.PrivateKey{alice}, genesis)
	id, err := TransactionID(lock)
	if err != nil {
		t.Fatal(err)
	}
	collisionView := map[Outpoint]Coin{
		funding:             {Output: input, Height: 1},
		{ID: id, Index: 42}: {Output: input, Height: 1},
	}
	before := make(map[Outpoint]Coin, len(collisionView))
	for point, coin := range collisionView {
		before[point] = coin
	}
	if _, err := ApplyTransaction(lock, collisionView, 2, genesis); err == nil {
		t.Fatal("accepted duplicate transaction ID with unspent outputs")
	}
	if !reflect.DeepEqual(before, collisionView) {
		t.Fatal("failed transaction modified UTXO view")
	}
	if _, err := ApplyTransaction(lock, view, 2, genesis); err != nil {
		t.Fatal(err)
	}
	if _, ok := view[funding]; ok {
		t.Fatal("funding output still unspent")
	}
	claim := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: Outpoint{ID: id}, Mode: SpendClaim, Secret: secret}},
		Outputs: []Output{{Value: testAmount(89), Key: bobKey}},
	}
	signInputs(t, &claim, lock.Outputs, []*btcec.PrivateKey{bob}, genesis)
	if _, err := ApplyTransaction(claim, view, 2, genesis); err != nil {
		t.Fatalf("same-block claim rejected: %v", err)
	}
	if _, err := ApplyTransaction(claim, view, 2, genesis); err == nil {
		t.Fatal("double spend accepted")
	}
}
