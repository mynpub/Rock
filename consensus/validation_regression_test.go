package consensus

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestClaimCannotRedirectPayoutWithOtherInputs(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	bob, bobKey := testPrivateKey(2)
	secret := [32]byte{3}
	contract := Output{Value: testAmount(100), Kind: Hashlock, Key: bobKey, RefundKey: aliceKey, Hash: sha256.Sum256(secret[:]), Expiry: 10}
	extra := Output{Value: testAmount(10), Key: aliceKey}
	first, second := Outpoint{Index: 1}, Outpoint{Index: 2}
	view := map[Outpoint]Coin{first: {Output: contract}, second: {Output: extra}}
	genesis := sha256.Sum256([]byte("chain"))
	tx := Transaction{
		Version: TransactionVersion,
		Inputs: []Input{
			{Previous: first, Mode: SpendClaim, Secret: secret},
			{Previous: second, Mode: SpendPayment},
		},
		Outputs: []Output{{Value: testAmount(99), Key: bobKey}, {Value: testAmount(10), Key: aliceKey}},
	}
	signInputs(t, &tx, []Output{contract, extra}, []*btcec.PrivateKey{bob, alice}, genesis)
	if _, err := ValidateTransaction(tx, view, 5, genesis); err == nil {
		t.Fatal("contract claim allowed change to a different key")
	}
	tx.Outputs[1].Key = bobKey
	signInputs(t, &tx, []Output{contract, extra}, []*btcec.PrivateKey{bob, alice}, genesis)
	if _, err := ValidateTransaction(tx, view, 5, genesis); err != nil {
		t.Fatalf("contract claim with authorized change rejected: %v", err)
	}
}

func TestBlockCannotSpendCoinbaseInSameBlock(t *testing.T) {
	key, pub := testPrivateKey(1)
	genesis := sha256.Sum256([]byte("chain"))
	block := testBlock(t, 1, []Output{{Value: testAmount(100), Key: pub}}, nil)
	id, err := CoinbaseID(block.Coinbase)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TransactionVersion, Inputs: []Input{{Previous: Outpoint{ID: id}}}, Outputs: []Output{{Value: testAmount(99), Key: pub}}}
	signInputs(t, &tx, block.Coinbase.Outputs, []*btcec.PrivateKey{key}, genesis)
	block.Transactions = []Transaction{tx}
	block.Header.MerkleRoot, err = BlockMerkleRoot(block)
	if err != nil {
		t.Fatal(err)
	}
	view := map[Outpoint]Coin{}
	before := map[Outpoint]Coin{}
	if _, err := ApplyBlock(block, view, 1, genesis); err == nil {
		t.Fatal("same-block coinbase spend accepted")
	}
	if !reflect.DeepEqual(view, before) {
		t.Fatal("rejected block changed original UTXO view")
	}
}
