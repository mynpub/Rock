package consensus

import (
	"errors"
	"fmt"
	"math"
	"math/big"
)

var ErrFutureTimestamp = errors.New("block timestamp is more than two hours in the future")

// ProofOfWork computes RandomX(key, header). The implementation must return
// an error rather than substituting a hash if RandomX cannot be initialized.
type ProofOfWork func(key [32]byte, header [HeaderByteSize]byte) ([32]byte, error)

// Network fixes a testnet's genesis and initial target. A production network
// must use independently reviewed and permanently fixed genesis bytes.
type Network struct {
	Genesis     Block
	GenesisHash [32]byte
	InitialBits uint32
}

// Chain is an in-memory validated candidate chain. Callers must externally
// synchronize all access. Histories and views are private to prevent callers
// mutating blocks or coins after validation.
type Chain struct {
	headers []Header
	hashes  [][32]byte
	view    map[Outpoint]Coin
	work    *big.Int
	pow     ProofOfWork
}

func CheckHeaderTime(header Header, ancestors []Header, now uint64) error {
	if header.Timestamp > now && header.Timestamp-now > 2*60*60 {
		return ErrFutureTimestamp
	}
	if len(ancestors) != 0 {
		median, err := MedianTimePast(ancestors)
		if err != nil {
			return err
		}
		if header.Timestamp <= median {
			return errors.New("block timestamp is not above median time past")
		}
	}
	return nil
}

// RequiredBits uses genesis as the first block in the first 2,016-header
// retarget window. Height 2,016 is therefore the first adjustment.
func RequiredBits(headers []Header, initialBits uint32) (uint32, error) {
	if _, err := Target(initialBits); err != nil {
		return 0, err
	}
	height := uint64(len(headers))
	if height == 0 {
		return initialBits, nil
	}
	if height%RetargetInterval != 0 {
		return headers[len(headers)-1].Bits, nil
	}
	return Retarget(headers[len(headers)-1].Bits, headers[len(headers)-int(RetargetInterval)].Timestamp, headers[len(headers)-1].Timestamp)
}

func NewChain(network Network, pow ProofOfWork, now uint64) (*Chain, error) {
	if pow == nil {
		return nil, errors.New("nil proof-of-work verifier")
	}
	block := network.Genesis
	if block.Header.PreviousHash != [32]byte{} || block.Header.Bits != network.InitialBits {
		return nil, errors.New("invalid genesis header")
	}
	if err := CheckHeaderTime(block.Header, nil, now); err != nil {
		return nil, err
	}
	key, err := GenesisKey(block.Header)
	if err != nil {
		return nil, err
	}
	raw, err := EncodeHeader(block.Header)
	if err != nil {
		return nil, err
	}
	hash, err := pow(key, raw)
	if err != nil {
		return nil, fmt.Errorf("hash genesis: %w", err)
	}
	valid, err := MeetsTarget(hash, network.InitialBits)
	if err != nil {
		return nil, err
	}
	if !valid || hash != network.GenesisHash {
		return nil, errors.New("invalid genesis proof of work or identity")
	}
	view, err := ApplyBlock(block, map[Outpoint]Coin{}, 0, hash)
	if err != nil {
		return nil, fmt.Errorf("invalid genesis: %w", err)
	}
	work, err := Work(network.InitialBits)
	if err != nil {
		return nil, err
	}
	return &Chain{
		headers: []Header{block.Header}, hashes: [][32]byte{hash},
		view: view, work: work, pow: pow,
	}, nil
}

func (c *Chain) Append(block Block, now uint64) error {
	if c == nil || len(c.headers) == 0 || c.pow == nil {
		return errors.New("uninitialized chain")
	}
	if uint64(len(c.headers)) == math.MaxUint64 {
		return errors.New("chain height overflow")
	}
	height := uint64(len(c.headers))
	if block.Header.PreviousHash != c.hashes[len(c.hashes)-1] {
		return errors.New("incorrect previous block hash")
	}
	bits, err := RequiredBits(c.headers, c.headers[0].Bits)
	if err != nil {
		return err
	}
	if block.Header.Bits != bits {
		return errors.New("incorrect block difficulty")
	}
	if err := CheckHeaderTime(block.Header, c.headers, now); err != nil {
		return err
	}
	keyHeight, err := KeyBlockHeight(height)
	if err != nil {
		return err
	}
	raw, err := EncodeHeader(block.Header)
	if err != nil {
		return err
	}
	hash, err := c.pow(c.hashes[keyHeight], raw)
	if err != nil {
		return fmt.Errorf("hash block: %w", err)
	}
	valid, err := MeetsTarget(hash, bits)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("invalid proof of work")
	}
	candidate, err := ApplyBlock(block, c.view, height, c.hashes[0])
	if err != nil {
		return err
	}
	work, err := Work(bits)
	if err != nil {
		return err
	}
	c.headers = append(c.headers, block.Header)
	c.hashes = append(c.hashes, hash)
	c.view = candidate
	c.work.Add(c.work, work)
	return nil
}

func (c *Chain) Height() uint64 {
	return uint64(len(c.headers) - 1)
}

func (c *Chain) Tip() [32]byte {
	return c.hashes[len(c.hashes)-1]
}

func (c *Chain) Genesis() [32]byte {
	return c.hashes[0]
}

func (c *Chain) NextBits() (uint32, error) {
	return RequiredBits(c.headers, c.headers[0].Bits)
}

func (c *Chain) NextKey() ([32]byte, error) {
	height, err := KeyBlockHeight(uint64(len(c.headers)))
	if err != nil {
		return [32]byte{}, err
	}
	return c.hashes[height], nil
}

func (c *Chain) MedianTimePast() (uint64, error) {
	return MedianTimePast(c.headers)
}

func (c *Chain) Work() *big.Int {
	return new(big.Int).Set(c.work)
}

func (c *Chain) Coins() map[Outpoint]Coin {
	copy := make(map[Outpoint]Coin, len(c.view))
	for point, coin := range c.view {
		copy[point] = coin
	}
	return copy
}

// Fork returns an independent snapshot suitable for testing an append before
// committing it to persistent storage.
func (c *Chain) Fork() *Chain {
	return &Chain{
		headers: append([]Header(nil), c.headers...),
		hashes:  append([][32]byte(nil), c.hashes...),
		view:    c.Coins(),
		work:    c.Work(),
		pow:     c.pow,
	}
}
