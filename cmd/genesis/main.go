// Command genesis mines the fixed draft-testnet genesis template.
package main

import (
	"fmt"
	"log"
	"math"

	"github.com/mynpub/Rock/consensus"
	"github.com/mynpub/Rock/rxhash"
)

func main() {
	hasher, err := rxhash.New()
	if err != nil {
		log.Fatal(err)
	}
	defer hasher.Close()
	block := consensus.DraftTestnetGenesis()
	key, err := consensus.GenesisKey(block.Header)
	if err != nil {
		log.Fatal(err)
	}
	for nonce := uint64(0); nonce <= math.MaxUint32; nonce++ {
		block.Header.Nonce = uint32(nonce)
		header, err := consensus.EncodeHeader(block.Header)
		if err != nil {
			log.Fatal(err)
		}
		hash, err := hasher.Hash(key, header)
		if err != nil {
			log.Fatal(err)
		}
		valid, err := consensus.MeetsTarget(hash, block.Header.Bits)
		if err != nil {
			log.Fatal(err)
		}
		if valid {
			fmt.Printf("nonce=%d\nhash=%x\n", nonce, hash)
			return
		}
	}
	log.Fatal("nonce space exhausted")
}
