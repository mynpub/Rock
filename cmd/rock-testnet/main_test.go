package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynpub/Rock/consensus"
	"github.com/mynpub/Rock/rxhash"
)

func TestChainEncodingRejectsMalformedData(t *testing.T) {
	raw, err := consensus.EncodeBlock(consensus.DraftTestnet().Genesis)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeChain([][]byte{raw})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeChain(encoded)
	if err != nil || len(decoded) != 1 || !bytes.Equal(decoded[0], raw) {
		t.Fatalf("chain round trip: %v", err)
	}
	for _, invalid := range [][]byte{nil, {1, 0, 0}, {2, 0, 0, 0, 1}, make([]byte, maxChainBytes+1)} {
		if _, err := decodeChain(invalid); err == nil {
			t.Fatal("malformed chain accepted")
		}
	}
}

func TestGenesisPersistenceAndMinedBlock(t *testing.T) {
	hasher, err := rxhash.New()
	if err != nil {
		t.Fatal(err)
	}
	defer hasher.Close()
	path := filepath.Join(t.TempDir(), "chain")
	n, err := newNode(path, nil, hasher)
	if err != nil {
		t.Fatal(err)
	}
	if n.chain.Height() != 0 || n.chain.Genesis() != consensus.DraftTestnet().GenesisHash {
		t.Fatal("invalid draft genesis")
	}
	if err := saveChain(path, n.blocks); err != nil {
		t.Fatal(err)
	}
	restarted, err := newNode(path, nil, hasher)
	if err != nil || restarted.chain.Tip() != n.chain.Tip() {
		t.Fatalf("restart failed: %v", err)
	}
	if err := os.WriteFile(path, []byte{1, 2, 3}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newNode(path, nil, hasher); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("corrupt chain was accepted")
	}
}
