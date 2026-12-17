package consensus

import (
	"encoding/hex"
	"testing"
)

func TestHeaderEncodingAndGenesisKey(t *testing.T) {
	header := Header{Version: BlockVersion, Timestamp: 1234567890, Bits: MainnetBits, Nonce: 7}
	for i := range header.PreviousHash {
		header.PreviousHash[i] = 0x11
		header.MerkleRoot[i] = 0x22
	}
	encoded, err := EncodeHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "01000000" +
		"1111111111111111111111111111111111111111111111111111111111111111" +
		"2222222222222222222222222222222222222222222222222222222222222222" +
		"d202964900000000d3cb021e07000000"
	if got := hex.EncodeToString(encoded[:]); got != expected {
		t.Fatalf("header = %s, want %s", got, expected)
	}
	decoded, err := DecodeHeader(encoded[:])
	if err != nil || decoded != header {
		t.Fatalf("round trip = %#v, %v", decoded, err)
	}
	key, err := GenesisKey(header)
	if err != nil {
		t.Fatal(err)
	}
	header.Nonce++
	otherNonce, err := GenesisKey(header)
	if err != nil || otherNonce != key {
		t.Fatal("genesis key changed with header nonce")
	}
	header.MerkleRoot[0]++
	otherRoot, err := GenesisKey(header)
	if err != nil || otherRoot == key {
		t.Fatal("genesis key did not change with coinbase Merkle root")
	}
	if _, err := DecodeHeader(encoded[:83]); err == nil {
		t.Fatal("accepted truncated header")
	}
	header.Version++
	if _, err := EncodeHeader(header); err == nil {
		t.Fatal("accepted unknown header version")
	}
}
