package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func testAmount(n int64) Amount {
	var amount Amount
	value := big.NewInt(n).Bytes()
	for i := range value {
		amount[i] = value[len(value)-1-i]
	}
	return amount
}

func testPrivateKey(n byte) (*btcec.PrivateKey, [32]byte) {
	raw := make([]byte, 32)
	raw[31] = n
	private, public := btcec.PrivKeyFromBytes(raw)
	var key [32]byte
	copy(key[:], schnorr.SerializePubKey(public))
	return private, key
}

func signInputs(t *testing.T, tx *Transaction, spent []Output, keys []*btcec.PrivateKey, genesis [32]byte) {
	t.Helper()
	for i := range tx.Inputs {
		digest, err := SigningDigest(*tx, spent, i, genesis)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := schnorr.Sign(keys[i], digest[:])
		if err != nil {
			t.Fatal(err)
		}
		copy(tx.Inputs[i].Signature[:], signature.Serialize())
	}
}

func TestTransactionEncodingVector(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0x11
	}
	tx := Transaction{
		Version: TransactionVersion, Retention: 2592000,
		Inputs:  []Input{{Previous: Outpoint{Index: 7}}},
		Outputs: []Output{{Value: testAmount(1), Key: key}},
	}
	raw, err := EncodeTransaction(tx)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "01000000008d27000000000001" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0700000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"01" + "01000000000000000000000000000000" + "00" +
		"1111111111111111111111111111111111111111111111111111111111111111"
	if got := hex.EncodeToString(raw); got != expected {
		t.Fatalf("wire encoding:\n%s\nwant:\n%s", got, expected)
	}
	id, err := TransactionID(tx)
	if err != nil || hex.EncodeToString(id[:]) != "3cc92efff5200a0f8151a3ff73d0ed7c9da731fe102121aaa1309e37992b6424" {
		t.Fatalf("transaction ID = %x, %v", id, err)
	}
	var spentKey [32]byte
	for i := range spentKey {
		spentKey[i] = 0x22
	}
	genesis := sha256.Sum256([]byte("network"))
	digest, err := SigningDigest(tx, []Output{{Value: testAmount(100), Key: spentKey}}, 0, genesis)
	if err != nil || hex.EncodeToString(digest[:]) != "87e553025a61f7499e043dcc6ec1b24a67dd03e4d9a7b9ba0daaef334ec30170" {
		t.Fatalf("signing digest = %x, %v", digest, err)
	}
	decoded, err := DecodeTransaction(raw)
	if err != nil || !reflect.DeepEqual(decoded, tx) {
		t.Fatalf("round trip = %#v, %v", decoded, err)
	}
	for _, invalid := range [][]byte{
		append(append([]byte(nil), raw...), 0),
		raw[:len(raw)-1],
		append(append(append([]byte(nil), raw[:12]...), 0xfd, 1, 0), raw[13:]...),
	} {
		if _, err := DecodeTransaction(invalid); err == nil {
			t.Fatal("accepted malformed, truncated or noncanonical transaction")
		}
	}
}

func TestBIP340ReferenceVector(t *testing.T) {
	pub, _ := hex.DecodeString("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
	rawSignature, _ := hex.DecodeString("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
	key, err := schnorr.ParsePubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.ParseSignature(rawSignature)
	if err != nil || !sig.Verify(make([]byte, 32), key) {
		t.Fatalf("official BIP-340 vector rejected: %v", err)
	}
}

func TestPaymentValidation(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	_, bobKey := testPrivateKey(2)
	point := Outpoint{ID: sha256.Sum256([]byte("previous")), Index: 3}
	prev := Output{Value: testAmount(100), Kind: Payment, Key: aliceKey}
	view := map[Outpoint]Coin{point: {Output: prev, Height: 1, Coinbase: true}}
	tx := Transaction{
		Version: TransactionVersion, Retention: 2592000,
		Inputs:  []Input{{Previous: point, Mode: SpendPayment}},
		Outputs: []Output{{Value: testAmount(70), Key: bobKey}, {Value: testAmount(25), Key: aliceKey}},
	}
	genesis := sha256.Sum256([]byte("network"))
	signInputs(t, &tx, []Output{prev}, []*btcec.PrivateKey{alice}, genesis)
	fee, err := ValidateTransaction(tx, view, 101, genesis)
	if err != nil || fee.Cmp(big.NewInt(5)) != 0 {
		t.Fatalf("valid payment: fee %v, %v", fee, err)
	}
	if _, err := ValidateTransaction(tx, view, 100, genesis); err == nil {
		t.Fatal("accepted immature coinbase")
	}
	wrongNetwork := sha256.Sum256([]byte("other network"))
	if _, err := ValidateTransaction(tx, view, 101, wrongNetwork); err == nil {
		t.Fatal("accepted signature on another network")
	}
	changed := tx
	changed.Outputs = append([]Output(nil), tx.Outputs...)
	changed.Outputs[0].Value = testAmount(71)
	if _, err := ValidateTransaction(changed, view, 101, genesis); err == nil {
		t.Fatal("accepted modified signed amount")
	}
	changed = tx
	changed.Inputs = append(append([]Input(nil), tx.Inputs...), tx.Inputs[0])
	if _, err := ValidateTransaction(changed, view, 101, genesis); err == nil {
		t.Fatal("accepted duplicate input")
	}
	changed = tx
	changed.Retention++
	if _, err := ValidateTransaction(changed, view, 101, genesis); err == nil {
		t.Fatal("accepted modified retention")
	}
	wrongView := map[Outpoint]Coin{point: {Output: Output{Value: testAmount(101), Key: aliceKey}}}
	if _, err := ValidateTransaction(tx, wrongView, 101, genesis); err == nil {
		t.Fatal("accepted signature for a different spent amount")
	}
}

func TestSwapClaimAndRefund(t *testing.T) {
	alice, refundKey := testPrivateKey(1)
	bob, recipient := testPrivateKey(2)
	_, other := testPrivateKey(3)
	var secret [32]byte
	copy(secret[:], bytes.Repeat([]byte{7}, 32))
	contract := Output{Value: testAmount(100), Kind: Hashlock, Key: recipient, RefundKey: refundKey, Hash: sha256.Sum256(secret[:]), Expiry: 10}
	point := Outpoint{ID: sha256.Sum256([]byte("contract"))}
	view := map[Outpoint]Coin{point: {Output: contract}}
	genesis := sha256.Sum256([]byte("network"))
	claim := Transaction{Version: TransactionVersion, Inputs: []Input{{Previous: point, Mode: SpendClaim, Secret: secret}}, Outputs: []Output{{Value: testAmount(99), Key: recipient}}}
	signInputs(t, &claim, []Output{contract}, []*btcec.PrivateKey{bob}, genesis)
	if _, err := ValidateTransaction(claim, view, 9, genesis); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
	if _, err := ValidateTransaction(claim, view, 10, genesis); err == nil {
		t.Fatal("accepted claim at expiry")
	}
	bad := claim
	bad.Inputs = append([]Input(nil), claim.Inputs...)
	bad.Inputs[0].Secret[0]++
	if _, err := ValidateTransaction(bad, view, 9, genesis); err == nil {
		t.Fatal("accepted wrong secret")
	}
	bad = claim
	bad.Outputs = []Output{{Value: testAmount(99), Key: other}}
	signInputs(t, &bad, []Output{contract}, []*btcec.PrivateKey{bob}, genesis)
	if _, err := ValidateTransaction(bad, view, 9, genesis); err == nil {
		t.Fatal("accepted redirected claim")
	}
	refund := Transaction{Version: TransactionVersion, Inputs: []Input{{Previous: point, Mode: SpendRefund}}, Outputs: []Output{{Value: testAmount(99), Key: refundKey}}}
	signInputs(t, &refund, []Output{contract}, []*btcec.PrivateKey{alice}, genesis)
	if _, err := ValidateTransaction(refund, view, 9, genesis); err == nil {
		t.Fatal("accepted early refund")
	}
	if _, err := ValidateTransaction(refund, view, 10, genesis); err != nil {
		t.Fatalf("valid refund rejected: %v", err)
	}
	wrongSigner := claim
	wrongSigner.Inputs = append([]Input(nil), claim.Inputs...)
	signInputs(t, &wrongSigner, []Output{contract}, []*btcec.PrivateKey{alice}, genesis)
	if _, err := ValidateTransaction(wrongSigner, view, 9, genesis); err == nil {
		t.Fatal("accepted unauthorized claim signer")
	}
	claimWire, err := EncodeTransaction(claim)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTransaction(claimWire)
	if err != nil || !reflect.DeepEqual(decoded, claim) {
		t.Fatalf("claim round trip: %#v, %v", decoded, err)
	}
}

func TestSignatureCommitsEveryInput(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	bob, bobKey := testPrivateKey(2)
	points := []Outpoint{{Index: 1}, {Index: 2}}
	spent := []Output{{Value: testAmount(40), Key: aliceKey}, {Value: testAmount(30), Key: bobKey}}
	view := map[Outpoint]Coin{points[0]: {Output: spent[0]}, points[1]: {Output: spent[1]}}
	tx := Transaction{Version: TransactionVersion, Inputs: []Input{{Previous: points[0]}, {Previous: points[1]}}, Outputs: []Output{{Value: testAmount(69), Key: aliceKey}}}
	genesis := sha256.Sum256([]byte("network"))
	signInputs(t, &tx, spent, []*btcec.PrivateKey{alice, bob}, genesis)
	if _, err := ValidateTransaction(tx, view, 1, genesis); err != nil {
		t.Fatal(err)
	}
	spent[1].Value = testAmount(31)
	view[points[1]] = Coin{Output: spent[1]}
	if _, err := ValidateTransaction(tx, view, 1, genesis); err == nil {
		t.Fatal("accepted signatures after another input amount changed")
	}
}

func TestRejectInvalidTransactionFields(t *testing.T) {
	_, key := testPrivateKey(1)
	valid := Transaction{Version: TransactionVersion, Inputs: []Input{{}}, Outputs: []Output{{Value: testAmount(1), Key: key}}}
	for _, mutate := range []func(*Transaction){
		func(tx *Transaction) { tx.Version++ },
		func(tx *Transaction) { tx.Inputs[0].Mode = 3 },
		func(tx *Transaction) { tx.Inputs[0].Secret[0] = 1 },
		func(tx *Transaction) { tx.Outputs[0].Value = Amount{} },
		func(tx *Transaction) { tx.Outputs[0].Expiry = 1 },
		func(tx *Transaction) { tx.Outputs[0].Kind = 3 },
	} {
		tx := valid
		tx.Inputs = append([]Input(nil), valid.Inputs...)
		tx.Outputs = append([]Output(nil), valid.Outputs...)
		mutate(&tx)
		if _, err := EncodeTransaction(tx); err == nil {
			t.Fatal("accepted invalid field")
		}

	}
	if _, err := DecodeTransaction(bytes.Repeat([]byte{0}, MaxBlockBytes+1)); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatal("accepted oversized transaction")
	}
}

func TestLockAndContractSpendingRules(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	bob, bobKey := testPrivateKey(2)
	point := Outpoint{Index: 1}
	prev := Output{Value: testAmount(100), Key: aliceKey}
	view := map[Outpoint]Coin{point: {Output: prev}}
	secret := [32]byte{1}
	genesis := [32]byte{9}
	lock := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: point}},
		Outputs: []Output{{Value: testAmount(90), Kind: Hashlock, Key: bobKey, RefundKey: aliceKey, Hash: sha256.Sum256(secret[:]), Expiry: 3}},
	}
	signInputs(t, &lock, []Output{prev}, []*btcec.PrivateKey{alice}, genesis)
	if _, err := ValidateTransaction(lock, view, 2, genesis); err != nil {
		t.Fatalf("valid lock rejected: %v", err)
	}
	if _, err := ValidateTransaction(lock, view, 3, genesis); err == nil {
		t.Fatal("accepted lock at expiry")
	}
	encoded, err := EncodeTransaction(lock)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTransaction(encoded)
	if err != nil || !reflect.DeepEqual(decoded, lock) {
		t.Fatalf("lock round trip: %#v, %v", decoded, err)
	}
	contract := lock.Outputs[0]
	contractPoint := Outpoint{Index: 2}
	claim := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: contractPoint, Mode: SpendClaim, Secret: secret}},
		Outputs: []Output{{Value: testAmount(89), Key: bobKey}},
	}
	signInputs(t, &claim, []Output{contract}, []*btcec.PrivateKey{bob}, genesis)
	if _, err := ValidateTransaction(claim, map[Outpoint]Coin{contractPoint: {Output: contract}}, 2, genesis); err != nil {
		t.Fatalf("valid claim rejected: %v", err)
	}
}

func FuzzDecodeTransaction(f *testing.F) {
	tx := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{}},
		Outputs: []Output{{Value: testAmount(1)}},
	}
	seed, err := EncodeTransaction(tx)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		tx, err := DecodeTransaction(data)
		if err != nil {
			return
		}
		encoded, err := EncodeTransaction(tx)
		if err != nil || !bytes.Equal(encoded, data) {
			t.Fatalf("noncanonical round trip: %v", err)
		}
	})
}
