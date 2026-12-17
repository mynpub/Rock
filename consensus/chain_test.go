package consensus

import (
	"errors"
	"math"
	"math/big"
	"testing"
)

func TestChainValidationAndAtomicAppend(t *testing.T) {
	var zero [32]byte
	var lastKey [32]byte
	pow := func(key [32]byte, _ [HeaderByteSize]byte) ([32]byte, error) {
		lastKey = key
		return zero, nil
	}
	genesis := testBlock(t, 0, nil, nil)
	genesis.Header.Timestamp = 1
	network := Network{Genesis: genesis, GenesisHash: zero, InitialBits: MainnetBits}
	chain, err := NewChain(network, pow, 100)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := GenesisKey(genesis.Header)
	if lastKey != key || chain.Height() != 0 {
		t.Fatal("genesis key or height incorrect")
	}
	block := testBlock(t, 1, nil, nil)
	block.Header.PreviousHash = chain.Tip()
	block.Header.Timestamp = 2
	if err := chain.Append(block, 100); err != nil {
		t.Fatal(err)
	}
	if chain.Height() != 1 || lastKey != zero {
		t.Fatal("first block did not use genesis hash")
	}
	before := chain.Work()
	invalid := testBlock(t, 2, nil, nil)
	invalid.Header.PreviousHash = chain.Tip()
	invalid.Header.Timestamp = 1
	if err := chain.Append(invalid, 100); err == nil {
		t.Fatal("accepted block at or before median")
	}
	if chain.Height() != 1 || chain.Work().Cmp(before) != 0 {
		t.Fatal("invalid block changed chain")
	}
	invalid.Header.Timestamp = 3
	invalid.Header.Bits = 0x1d00ffff
	if err := chain.Append(invalid, 100); err == nil {
		t.Fatal("accepted incorrect target")
	}
	invalid.Header.Bits = MainnetBits
	invalid.Header.Timestamp = 7301
	if !errors.Is(chain.Append(invalid, 100), ErrFutureTimestamp) {
		t.Fatal("future block did not receive temporary error")
	}
	invalid.Header.Timestamp = 3
	chain.pow = func([32]byte, [HeaderByteSize]byte) ([32]byte, error) {
		return [32]byte{}, errors.New("hashing failed")
	}
	if err := chain.Append(invalid, 100); err == nil || chain.Height() != 1 {
		t.Fatal("hashing failure accepted or modified chain")
	}
}

func TestRequiredBitsRetargetBoundary(t *testing.T) {
	headers := make([]Header, RetargetInterval)
	for i := range headers {
		headers[i] = Header{Version: BlockVersion, Bits: MainnetBits, Timestamp: uint64(i) * 600}
	}
	before, err := RequiredBits(headers[:2015], MainnetBits)
	if err != nil || before != MainnetBits {
		t.Fatalf("premature retarget: %08x, %v", before, err)
	}
	got, err := RequiredBits(headers, MainnetBits)
	want, _ := Retarget(MainnetBits, headers[0].Timestamp, headers[len(headers)-1].Timestamp)
	if err != nil || got != want || got == MainnetBits {
		t.Fatalf("first retarget: %08x, %v, want %08x", got, err, want)
	}
}

func TestHeaderTimeOverflowSafety(t *testing.T) {
	if err := CheckHeaderTime(Header{Timestamp: math.MaxUint64}, nil, math.MaxUint64-1); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(CheckHeaderTime(Header{Timestamp: math.MaxUint64}, nil, 1), ErrFutureTimestamp) {
		t.Fatal("accepted distant future timestamp")
	}
}

func TestChainAccessorsReturnCopies(t *testing.T) {
	pow := func([32]byte, [HeaderByteSize]byte) ([32]byte, error) { return [32]byte{}, nil }
	genesis := testBlock(t, 0, nil, nil)
	chain, err := NewChain(Network{Genesis: genesis, InitialBits: MainnetBits}, pow, 0)
	if err != nil {
		t.Fatal(err)
	}
	work := chain.Work()
	work.SetInt64(0)
	if chain.Work().Cmp(big.NewInt(0)) == 0 {
		t.Fatal("work accessor exposed internal state")
	}
	coins := chain.Coins()
	coins[Outpoint{}] = Coin{}
	if len(chain.Coins()) != 0 {
		t.Fatal("coins accessor exposed internal state")
	}
}
