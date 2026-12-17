package consensus

// DraftTestnetBits targets roughly 1,000 RandomX hashes per block.
const DraftTestnetBits = uint32(0x1f418937)

// DraftTestnetGenesis returns the fixed reward-free testnet genesis template.
// It is distinct from the old v2 prototype and from any future mainnet.
func DraftTestnetGenesis() Block {
	cb := Coinbase{Version: CoinbaseVersion, Data: append(HeightPrefix(0), []byte("Rock draft testnet 2026")...)}
	block := Block{Header: Header{Version: BlockVersion, Timestamp: 1797465600, Bits: DraftTestnetBits}, Coinbase: cb}
	block.Header.MerkleRoot, _ = BlockMerkleRoot(block)
	block.Header.Nonce = 143
	return block
}

func DraftTestnet() Network {
	hash := [32]byte{
		0x9c, 0x6f, 0x6d, 0xb9, 0x19, 0x34, 0x9f, 0x7c,
		0x23, 0x83, 0x30, 0xea, 0xc4, 0x26, 0xca, 0x56,
		0xd3, 0xde, 0xca, 0x10, 0xfa, 0x62, 0x09, 0x95,
		0x69, 0x05, 0x11, 0xb2, 0xc9, 0x29, 0x0a, 0x00,
	}
	return Network{Genesis: DraftTestnetGenesis(), GenesisHash: hash, InitialBits: DraftTestnetBits}
}
