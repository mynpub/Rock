package consensus

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"reflect"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func testBlock(t *testing.T, height uint64, outputs []Output, txs []Transaction) Block {
	t.Helper()
	block := Block{
		Header:       Header{Version: BlockVersion, Bits: MainnetBits},
		Coinbase:     Coinbase{Version: CoinbaseVersion, Data: HeightPrefix(height), Outputs: outputs},
		Transactions: txs,
	}
	root, err := BlockMerkleRoot(block)
	if err != nil {
		t.Fatal(err)
	}
	block.Header.MerkleRoot = root
	return block
}

func TestHeightPrefix(t *testing.T) {
	for _, tt := range []struct {
		height uint64
		want   []byte
	}{
		{0, []byte{0}}, {1, []byte{0x51}}, {16, []byte{0x60}},
		{17, []byte{1, 17}}, {127, []byte{1, 127}},
		{128, []byte{2, 128, 0}}, {256, []byte{2, 0, 1}},
		{0xffffffffffffffff, []byte{9, 255, 255, 255, 255, 255, 255, 255, 255, 0}},
	} {
		if got := HeightPrefix(tt.height); !bytes.Equal(got, tt.want) {
			t.Errorf("HeightPrefix(%d) = %x, want %x", tt.height, got, tt.want)
		}
	}
}

func TestBlockEncodingAndMalformedData(t *testing.T) {
	_, key := testPrivateKey(1)
	block := testBlock(t, 1, []Output{{Value: testAmount(100), Key: key}}, nil)
	raw, err := EncodeBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeBlock(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := EncodeBlock(decoded)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("block round trip failed: %v", err)
	}
	for _, invalid := range [][]byte{
		raw[:len(raw)-1],
		append(append([]byte(nil), raw...), 0),
		append(append(append([]byte(nil), raw[:HeaderByteSize]...), 0xfd, 1, 0), raw[HeaderByteSize+1:]...),
		bytes.Repeat([]byte{0}, MaxBlockBytes+1),
	} {
		if _, err := DecodeBlock(invalid); err == nil {
			t.Fatal("accepted malformed block")
		}
	}
}

func TestApplyBlockCoinbaseAndAtomicity(t *testing.T) {
	alice, aliceKey := testPrivateKey(1)
	_, bobKey := testPrivateKey(2)
	genesis := sha256.Sum256([]byte("network"))
	point := Outpoint{ID: sha256.Sum256([]byte("funding"))}
	funding := Output{Value: testAmount(100), Key: aliceKey}
	view := map[Outpoint]Coin{point: {Output: funding, Height: 1}}
	tx := Transaction{
		Version: TransactionVersion,
		Inputs:  []Input{{Previous: point}},
		Outputs: []Output{{Value: testAmount(90), Key: bobKey}},
	}
	signInputs(t, &tx, []Output{funding}, []*btcec.PrivateKey{alice}, genesis)
	block := testBlock(t, 2, []Output{{Value: testAmount(10), Key: aliceKey}}, []Transaction{tx})
	result, err := ApplyBlock(block, view, 2, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := view[point]; !ok {
		t.Fatal("successful validation modified caller view")
	}
	if _, ok := result[point]; ok {
		t.Fatal("spent output remains in result")
	}
	cbID, _ := CoinbaseID(block.Coinbase)
	if coin, ok := result[Outpoint{ID: cbID}]; !ok || !coin.Coinbase || coin.Height != 2 {
		t.Fatal("coinbase output not added with maturity metadata")
	}
	original := make(map[Outpoint]Coin, len(view))
	for k, v := range view {
		original[k] = v
	}
	bad := block
	bad.Header.MerkleRoot[0]++
	if _, err := ApplyBlock(bad, view, 2, genesis); err == nil || !reflect.DeepEqual(view, original) {
		t.Fatal("invalid block accepted or modified caller view")
	}
	bad = block
	bad.Coinbase.Data = HeightPrefix(3)
	bad.Header.MerkleRoot, _ = BlockMerkleRoot(bad)
	if _, err := ApplyBlock(bad, view, 2, genesis); err == nil {
		t.Fatal("wrong coinbase height accepted")
	}
	bad = block
	bad.Transactions = []Transaction{tx, tx}
	if _, err := ApplyBlock(bad, view, 2, genesis); err == nil {
		t.Fatal("duplicate transaction accepted")
	}
}

func TestCoinbaseLimitAndMaturity(t *testing.T) {
	alice, key := testPrivateKey(1)
	genesis := sha256.Sum256([]byte("network"))
	oneRock := new(big.Int).Mul(big.NewInt(500000001), unitsPerRock()).Bytes()
	var tooMuch Amount
	for i := range oneRock {
		tooMuch[i] = oneRock[len(oneRock)-1-i]
	}
	oversubsidy := testBlock(t, 1, []Output{{Value: tooMuch, Key: key}}, nil)
	if _, err := ApplyBlock(oversubsidy, map[Outpoint]Coin{}, 1, genesis); err == nil {
		t.Fatal("over-subsidy coinbase accepted")
	}
	block := testBlock(t, 1, []Output{{Value: testAmount(100), Key: key}}, nil)
	view, err := ApplyBlock(block, map[Outpoint]Coin{}, 1, genesis)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := CoinbaseID(block.Coinbase)
	tx := Transaction{Version: TransactionVersion, Inputs: []Input{{Previous: Outpoint{ID: id}}}, Outputs: []Output{{Value: testAmount(99), Key: key}}}
	signInputs(t, &tx, block.Coinbase.Outputs, []*btcec.PrivateKey{alice}, genesis)
	if _, err := ApplyTransaction(tx, view, 100, genesis); err == nil {
		t.Fatal("premature coinbase spend accepted")
	}
	if _, err := ApplyTransaction(tx, view, 101, genesis); err != nil {
		t.Fatalf("mature coinbase spend rejected: %v", err)
	}
	invalidGenesis := testBlock(t, 0, []Output{{Value: testAmount(1), Key: key}}, nil)
	if _, err := ApplyBlock(invalidGenesis, map[Outpoint]Coin{}, 0, genesis); err == nil {
		t.Fatal("genesis payout accepted")
	}
}

func TestMedianTimePast(t *testing.T) {
	headers := []Header{{Timestamp: 4}, {Timestamp: 1}, {Timestamp: 3}, {Timestamp: 2}}
	median, err := MedianTimePast(headers)
	if err != nil || median != 3 {
		t.Fatalf("median = %d, %v", median, err)
	}
	if _, err := MedianTimePast(nil); err == nil {
		t.Fatal("empty history accepted")
	}
}

func FuzzDecodeBlock(f *testing.F) {
	block := Block{Header: Header{Version: BlockVersion, Bits: MainnetBits}, Coinbase: Coinbase{Version: CoinbaseVersion, Data: HeightPrefix(0)}}
	block.Header.MerkleRoot, _ = BlockMerkleRoot(block)
	seed, err := EncodeBlock(block)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		block, err := DecodeBlock(data)
		if err != nil {
			return
		}
		encoded, err := EncodeBlock(block)
		if err != nil || !bytes.Equal(encoded, data) {
			t.Fatalf("noncanonical block round trip: %v", err)
		}
	})
}
