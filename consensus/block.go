package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
)

const CoinbaseVersion = uint32(1)

// Coinbase is a distinct, reward-only transaction; Data begins with the
// canonical block-height push and may contain a message or extra nonce.
type Coinbase struct {
	Version uint32
	Data    []byte
	Outputs []Output
}

type Block struct {
	Header       Header
	Coinbase     Coinbase
	Transactions []Transaction
}

// HeightPrefix returns the BIP-34 minimal script-number push, including
// OP_0 and OP_1 through OP_16 for small heights.
func HeightPrefix(height uint64) []byte {
	if height == 0 {
		return []byte{0}
	}
	if height <= 16 {
		return []byte{byte(0x50 + height)}
	}
	var number []byte
	for height != 0 {
		number = append(number, byte(height))
		height >>= 8
	}
	if number[len(number)-1]&0x80 != 0 {
		number = append(number, 0)
	}
	return append([]byte{byte(len(number))}, number...)
}

func EncodeCoinbase(cb Coinbase) ([]byte, error) {
	if cb.Version != CoinbaseVersion || len(cb.Data) == 0 || len(cb.Data) > 80 {
		return nil, errors.New("invalid coinbase version or data length")
	}
	if len(cb.Outputs) > MaxBlockBytes/49 {
		return nil, errors.New("too many coinbase outputs")
	}
	var w bytes.Buffer
	writeUint32(&w, cb.Version)
	writeCompact(&w, uint64(len(cb.Data)))
	w.Write(cb.Data)
	writeCompact(&w, uint64(len(cb.Outputs)))
	total := new(big.Int)
	for _, out := range cb.Outputs {
		if out.Kind != Payment {
			return nil, errors.New("coinbase output must be a payment")
		}
		if err := writeOutput(&w, out); err != nil {
			return nil, err
		}
		total.Add(total, amountValue(out.Value))
		if total.Cmp(SupplyCap()) > 0 {
			return nil, errors.New("coinbase outputs exceed supply cap")
		}
	}
	if w.Len() > MaxBlockBytes {
		return nil, errors.New("coinbase exceeds block size limit")
	}
	return w.Bytes(), nil
}

func DecodeCoinbase(data []byte) (Coinbase, error) {
	var cb Coinbase
	if len(data) > MaxBlockBytes {
		return cb, errors.New("coinbase exceeds block size limit")
	}
	r := bytes.NewReader(data)
	if err := binary.Read(r, binary.LittleEndian, &cb.Version); err != nil {
		return cb, err
	}
	length, err := readCompact(r)
	if err != nil {
		return cb, err
	}
	if length == 0 || length > 80 || length > uint64(r.Len()) {
		return cb, errors.New("invalid coinbase data length")
	}
	cb.Data = make([]byte, int(length))
	if _, err := io.ReadFull(r, cb.Data); err != nil {
		return cb, err
	}
	count, err := readCompact(r)
	if err != nil {
		return cb, err
	}
	if count > MaxBlockBytes/49 || count > uint64(r.Len()/49) {
		return cb, errors.New("invalid coinbase output count")
	}
	cb.Outputs = make([]Output, int(count))
	for i := range cb.Outputs {
		if cb.Outputs[i], err = readOutput(r); err != nil {
			return cb, err
		}
	}
	if r.Len() != 0 {
		return cb, errors.New("trailing coinbase data")
	}
	if _, err := EncodeCoinbase(cb); err != nil {
		return cb, err
	}
	return cb, nil
}

func CoinbaseID(cb Coinbase) ([32]byte, error) {
	var zero [32]byte
	data, err := EncodeCoinbase(cb)
	if err != nil {
		return zero, err
	}
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:]), nil
}

func EncodeBlock(block Block) ([]byte, error) {
	header, err := EncodeHeader(block.Header)
	if err != nil {
		return nil, err
	}
	cb, err := EncodeCoinbase(block.Coinbase)
	if err != nil {
		return nil, err
	}
	// A block contains one coinbase followed by ordinary transactions. Lengths
	// make each object unambiguous and are included in the size limit.
	var w bytes.Buffer
	w.Write(header[:])
	writeCompact(&w, uint64(len(block.Transactions))+1)
	writeCompact(&w, uint64(len(cb)))
	w.Write(cb)
	for _, tx := range block.Transactions {
		raw, err := EncodeTransaction(tx)
		if err != nil {
			return nil, err
		}
		writeCompact(&w, uint64(len(raw)))
		w.Write(raw)
		if w.Len() > MaxBlockBytes {
			return nil, errors.New("block exceeds size limit")
		}
	}
	if w.Len() > MaxBlockBytes {
		return nil, errors.New("block exceeds size limit")
	}
	return w.Bytes(), nil
}

func DecodeBlock(data []byte) (Block, error) {
	var block Block
	if len(data) > MaxBlockBytes || len(data) < HeaderByteSize {
		return block, errors.New("invalid block length")
	}
	var err error
	if block.Header, err = DecodeHeader(data[:HeaderByteSize]); err != nil {
		return block, err
	}
	r := bytes.NewReader(data[HeaderByteSize:])
	count, err := readCompact(r)
	if err != nil {
		return block, err
	}
	// Even the smallest ordinary transaction takes over 100 bytes.
	if count == 0 || count > MaxBlockBytes/100+1 {
		return block, errors.New("invalid block transaction count")
	}
	readItem := func() ([]byte, error) {
		length, err := readCompact(r)
		if err != nil {
			return nil, err
		}
		if length == 0 || length > uint64(r.Len()) {
			return nil, errors.New("invalid block item length")
		}
		item := make([]byte, int(length))
		_, err = io.ReadFull(r, item)
		return item, err
	}
	cb, err := readItem()
	if err != nil {
		return block, err
	}
	if block.Coinbase, err = DecodeCoinbase(cb); err != nil {
		return block, err
	}
	block.Transactions = make([]Transaction, int(count-1))
	for i := range block.Transactions {
		raw, err := readItem()
		if err != nil {
			return block, err
		}
		if block.Transactions[i], err = DecodeTransaction(raw); err != nil {
			return block, err
		}
	}
	if r.Len() != 0 {
		return block, errors.New("trailing block data")
	}
	return block, nil
}

func BlockMerkleRoot(block Block) ([32]byte, error) {
	var zero [32]byte
	id, err := CoinbaseID(block.Coinbase)
	if err != nil {
		return zero, err
	}
	ids := make([][32]byte, 1, len(block.Transactions)+1)
	ids[0] = id
	for _, tx := range block.Transactions {
		id, err := TransactionID(tx)
		if err != nil {
			return zero, err
		}
		ids = append(ids, id)
	}
	return MerkleRoot(ids)
}

// ApplyBlock applies coinbase and transactions to a copy of the input view.
// On error the caller's view remains unchanged. This checks block contents,
// not the header's chain linkage, time, target or proof of work.
func ApplyBlock(block Block, view map[Outpoint]Coin, height uint64, genesis [32]byte) (map[Outpoint]Coin, error) {
	if view == nil {
		return nil, errors.New("nil UTXO view")
	}
	if _, err := EncodeBlock(block); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(block.Coinbase.Data, HeightPrefix(height)) {
		return nil, errors.New("coinbase height does not match block")
	}
	root, err := BlockMerkleRoot(block)
	if err != nil {
		return nil, err
	}
	if root != block.Header.MerkleRoot {
		return nil, errors.New("incorrect Merkle root")
	}
	if height == 0 && (len(block.Coinbase.Outputs) != 0 || len(block.Transactions) != 0) {
		return nil, errors.New("genesis cannot contain payouts or transactions")
	}
	candidate := make(map[Outpoint]Coin, len(view)+len(block.Transactions))
	for point, coin := range view {
		candidate[point] = coin
	}
	cbID, err := CoinbaseID(block.Coinbase)
	if err != nil {
		return nil, err
	}
	for point := range candidate {
		if point.ID == cbID {
			return nil, errors.New("coinbase ID has unspent outputs")
		}
	}
	payout := new(big.Int)
	for i, out := range block.Coinbase.Outputs {
		payout.Add(payout, amountValue(out.Value))
		candidate[Outpoint{ID: cbID, Index: uint32(i)}] = Coin{Output: out, Height: height, Coinbase: true}
	}
	fees := new(big.Int)
	for i, tx := range block.Transactions {
		fee, err := ApplyTransaction(tx, candidate, height, genesis)
		if err != nil {
			return nil, fmt.Errorf("transaction %d: %w", i, err)
		}
		fees.Add(fees, fee)
		if fees.Cmp(SupplyCap()) > 0 {
			return nil, errors.New("total fees exceed supply cap")
		}
	}
	available := new(big.Int).Add(Subsidy(height), fees)
	if available.Cmp(SupplyCap()) > 0 || payout.Cmp(available) > 0 {
		return nil, errors.New("coinbase payout exceeds available reward")
	}
	return candidate, nil
}

// MedianTimePast returns the median of up to the last 11 ancestor timestamps.
func MedianTimePast(ancestors []Header) (uint64, error) {
	if len(ancestors) == 0 {
		return 0, errors.New("no ancestor timestamps")
	}
	if len(ancestors) > 11 {
		ancestors = ancestors[len(ancestors)-11:]
	}
	times := make([]uint64, len(ancestors))
	for i, header := range ancestors {
		times[i] = header.Timestamp
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	return times[len(times)/2], nil
}
