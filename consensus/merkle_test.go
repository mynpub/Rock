package consensus

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestMerkleRoot(t *testing.T) {
	a := sha256.Sum256([]byte("a"))
	b := sha256.Sum256([]byte("b"))
	c := sha256.Sum256([]byte("c"))
	pair := func(left, right [32]byte) [32]byte {
		var data [64]byte
		copy(data[:32], left[:])
		copy(data[32:], right[:])
		once := sha256.Sum256(data[:])
		return sha256.Sum256(once[:])
	}
	for _, tt := range []struct {
		ids  [][32]byte
		want [32]byte
	}{
		{[][32]byte{a}, a},
		{[][32]byte{a, b}, pair(a, b)},
		{[][32]byte{a, b, c}, pair(pair(a, b), pair(c, c))},
	} {
		got, err := MerkleRoot(tt.ids)
		if err != nil || got != tt.want {
			t.Fatalf("MerkleRoot(%d IDs) = %x, %v, want %x", len(tt.ids), got, err, tt.want)
		}
	}
	if _, err := MerkleRoot(nil); err == nil {
		t.Fatal("accepted empty Merkle tree")
	}
	if _, err := MerkleRoot([][32]byte{a, b, c, a}); err == nil {
		t.Fatal("accepted duplicate transaction IDs")
	}
	root, err := MerkleRoot([][32]byte{a, b, c})
	if err != nil || hex.EncodeToString(root[:]) != "bd26024cc30d3da0b368d88e3183968d1da0f746bcb2c7e287499396f1e0267d" {
		t.Fatalf("three-leaf reference vector: %x, %v", root, err)
	}
}
