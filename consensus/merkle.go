package consensus

import (
	"crypto/sha256"
	"errors"
)

// MerkleRoot computes a Bitcoin-style root from ordered raw transaction ID
// bytes. It rejects duplicate IDs and repeated branches rather than silently
// accepting an ambiguous tree. At least one transaction is required.
func MerkleRoot(ids [][32]byte) ([32]byte, error) {
	var zero [32]byte
	if len(ids) == 0 {
		return zero, errors.New("empty transaction list")
	}
	seen := make(map[[32]byte]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			return zero, errors.New("duplicate transaction ID")
		}
		seen[id] = true
	}
	level := append([][32]byte(nil), ids...)
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
				if level[i] == right {
					return zero, errors.New("mutated Merkle tree")
				}
			}
			var pair [64]byte
			copy(pair[:32], level[i][:])
			copy(pair[32:], right[:])
			first := sha256.Sum256(pair[:])
			next = append(next, sha256.Sum256(first[:]))
		}
		level = next
	}
	return level[0], nil
}
