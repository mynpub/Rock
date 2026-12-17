package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	TransactionVersion = uint32(1)
	MaxBlockBytes      = 100000
	Payment            = byte(0)
	Hashlock           = byte(1)
	SpendPayment       = byte(0)
	SpendClaim         = byte(1)
	SpendRefund        = byte(2)
)

// Amount is an unsigned 128-bit integer, in little-endian smallest units.
type Amount [16]byte

type Outpoint struct {
	ID    [32]byte
	Index uint32
}

type Input struct {
	Previous  Outpoint
	Mode      byte
	Secret    [32]byte
	Signature [64]byte
}

type Output struct {
	Value     Amount
	Kind      byte
	Key       [32]byte
	RefundKey [32]byte
	Hash      [32]byte
	Expiry    uint64
}

type Transaction struct {
	Version   uint32
	Retention uint64
	Inputs    []Input
	Outputs   []Output
}

type Coin struct {
	Output   Output
	Height   uint64
	Coinbase bool
}

func amountValue(amount Amount) *big.Int {
	var reversed [16]byte
	for i := range amount {
		reversed[len(amount)-1-i] = amount[i]
	}
	return new(big.Int).SetBytes(reversed[:])
}

func writeUint16(w *bytes.Buffer, n uint16) {
	var data [2]byte
	binary.LittleEndian.PutUint16(data[:], n)
	w.Write(data[:])
}

func writeUint32(w *bytes.Buffer, n uint32) {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], n)
	w.Write(data[:])
}

func writeUint64(w *bytes.Buffer, n uint64) {
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], n)
	w.Write(data[:])
}

func writeCompact(w *bytes.Buffer, n uint64) {
	switch {
	case n < 253:
		w.WriteByte(byte(n))
	case n <= 0xffff:
		w.WriteByte(253)
		writeUint16(w, uint16(n))
	case n <= 0xffffffff:
		w.WriteByte(254)
		writeUint32(w, uint32(n))
	default:
		w.WriteByte(255)
		writeUint64(w, n)
	}
}

func readCompact(r *bytes.Reader) (uint64, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch prefix {
	case 253:
		var n uint16
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return 0, err
		}
		if n < 253 {
			return 0, errors.New("noncanonical CompactSize")
		}
		return uint64(n), nil
	case 254:
		var n uint32
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return 0, err
		}
		if n <= 0xffff {
			return 0, errors.New("noncanonical CompactSize")
		}
		return uint64(n), nil
	case 255:
		var n uint64
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return 0, err
		}
		if n <= 0xffffffff {
			return 0, errors.New("noncanonical CompactSize")
		}
		return n, nil
	default:
		return uint64(prefix), nil
	}
}

func writeOutput(w *bytes.Buffer, out Output) error {
	value := amountValue(out.Value)
	if value.Sign() <= 0 || value.Cmp(SupplyCap()) > 0 {
		return errors.New("output value out of range")
	}
	w.Write(out.Value[:])
	w.WriteByte(out.Kind)
	w.Write(out.Key[:])
	switch out.Kind {
	case Payment:
		if out.RefundKey != [32]byte{} || out.Hash != [32]byte{} || out.Expiry != 0 {
			return errors.New("unexpected payment fields")
		}
	case Hashlock:
		if out.Expiry == 0 {
			return errors.New("zero contract expiry")
		}
		w.Write(out.RefundKey[:])
		w.Write(out.Hash[:])
		writeUint64(w, out.Expiry)
	default:
		return errors.New("unknown output type")
	}
	return nil
}

func readOutput(r *bytes.Reader) (Output, error) {
	var out Output
	if _, err := io.ReadFull(r, out.Value[:]); err != nil {
		return out, err
	}
	kind, err := r.ReadByte()
	if err != nil {
		return out, err
	}
	out.Kind = kind
	if _, err := io.ReadFull(r, out.Key[:]); err != nil {
		return out, err
	}
	if kind == Hashlock {
		if _, err := io.ReadFull(r, out.RefundKey[:]); err != nil {
			return out, err
		}
		if _, err := io.ReadFull(r, out.Hash[:]); err != nil {
			return out, err
		}
		if err := binary.Read(r, binary.LittleEndian, &out.Expiry); err != nil {
			return out, err
		}
	}
	var check bytes.Buffer
	if err := writeOutput(&check, out); err != nil {
		return out, err
	}
	return out, nil
}

// encodeTransaction includes witnesses' modes and secrets in both forms.
// Only the signature bytes are omitted from the signing form.
func encodeTransaction(tx Transaction, signatures bool) ([]byte, error) {
	if tx.Version != TransactionVersion || len(tx.Inputs) == 0 || len(tx.Outputs) == 0 || len(tx.Outputs) > 2 {
		return nil, errors.New("invalid version or input/output count")
	}
	// Each complete input is at least 101 bytes, and must fit in a block.
	if len(tx.Inputs) > MaxBlockBytes/101 {
		return nil, errors.New("too many inputs")
	}
	var w bytes.Buffer
	writeUint32(&w, tx.Version)
	writeUint64(&w, tx.Retention)
	writeCompact(&w, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		w.Write(in.Previous.ID[:])
		writeUint32(&w, in.Previous.Index)
		w.WriteByte(in.Mode)
		switch in.Mode {
		case SpendPayment, SpendRefund:
			if in.Secret != [32]byte{} {
				return nil, errors.New("unexpected secret")
			}
		case SpendClaim:
			w.Write(in.Secret[:])
		default:
			return nil, errors.New("unknown spend mode")
		}
		if signatures {
			w.Write(in.Signature[:])
		}
	}
	writeCompact(&w, uint64(len(tx.Outputs)))
	for _, out := range tx.Outputs {
		if err := writeOutput(&w, out); err != nil {
			return nil, err
		}
	}
	if w.Len() > MaxBlockBytes {
		return nil, errors.New("transaction exceeds block size limit")
	}
	return w.Bytes(), nil
}

func EncodeTransaction(tx Transaction) ([]byte, error) {
	return encodeTransaction(tx, true)
}

func DecodeTransaction(data []byte) (Transaction, error) {
	var tx Transaction
	if len(data) > MaxBlockBytes {
		return tx, errors.New("transaction exceeds block size limit")
	}
	r := bytes.NewReader(data)
	if err := binary.Read(r, binary.LittleEndian, &tx.Version); err != nil {
		return tx, err
	}
	if err := binary.Read(r, binary.LittleEndian, &tx.Retention); err != nil {
		return tx, err
	}
	count, err := readCompact(r)
	if err != nil {
		return tx, err
	}
	if count == 0 || count > MaxBlockBytes/101 || count > uint64(r.Len()/101) {
		return tx, errors.New("invalid input count")
	}
	tx.Inputs = make([]Input, int(count))
	for i := range tx.Inputs {
		in := &tx.Inputs[i]
		if _, err := io.ReadFull(r, in.Previous.ID[:]); err != nil {
			return tx, err
		}
		if err := binary.Read(r, binary.LittleEndian, &in.Previous.Index); err != nil {
			return tx, err
		}
		if in.Mode, err = r.ReadByte(); err != nil {
			return tx, err
		}
		switch in.Mode {
		case SpendPayment, SpendRefund:
		case SpendClaim:
			if _, err := io.ReadFull(r, in.Secret[:]); err != nil {
				return tx, err
			}
		default:
			return tx, errors.New("unknown spend mode")
		}
		if _, err := io.ReadFull(r, in.Signature[:]); err != nil {
			return tx, err
		}
	}
	count, err = readCompact(r)
	if err != nil {
		return tx, err
	}
	if count == 0 || count > 2 {
		return tx, errors.New("invalid output count")
	}
	tx.Outputs = make([]Output, int(count))
	for i := range tx.Outputs {
		if tx.Outputs[i], err = readOutput(r); err != nil {
			return tx, err
		}
	}
	if r.Len() != 0 {
		return tx, errors.New("trailing transaction data")
	}
	if _, err := EncodeTransaction(tx); err != nil {
		return tx, err
	}
	return tx, nil
}

func TransactionID(tx Transaction) ([32]byte, error) {
	var zero [32]byte
	data, err := EncodeTransaction(tx)
	if err != nil {
		return zero, err
	}
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:]), nil
}

// SigningDigest commits to the unsigned transaction, genesis hash, input
// index and every spent output, in input order. The caller must resolve those
// outputs from the validated candidate chain, not from an untrusted signer.
func SigningDigest(tx Transaction, spent []Output, index int, genesis [32]byte) ([32]byte, error) {
	var zero [32]byte
	if len(spent) != len(tx.Inputs) || index < 0 || index >= len(tx.Inputs) {
		return zero, errors.New("invalid spent outputs or input index")
	}
	unsigned, err := encodeTransaction(tx, false)
	if err != nil {
		return zero, err
	}
	var message bytes.Buffer
	message.Write(genesis[:])
	writeUint32(&message, uint32(index))
	message.Write(unsigned)
	for _, out := range spent {
		if err := writeOutput(&message, out); err != nil {
			return zero, err
		}
	}
	tag := sha256.Sum256([]byte("Rock/txsig/v1"))
	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write(message.Bytes())
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// ValidateTransaction validates a non-coinbase transaction against the UTXO
// view at the candidate block height without modifying the view.
func ValidateTransaction(tx Transaction, view map[Outpoint]Coin, height uint64, genesis [32]byte) (*big.Int, error) {
	if _, err := EncodeTransaction(tx); err != nil {
		return nil, err
	}
	spent := make([]Output, len(tx.Inputs))
	seen := make(map[Outpoint]bool, len(tx.Inputs))
	totalIn, totalOut := new(big.Int), new(big.Int)
	contractInput := -1
	for i, in := range tx.Inputs {
		if seen[in.Previous] {
			return nil, errors.New("duplicate input")
		}
		seen[in.Previous] = true
		coin, ok := view[in.Previous]
		if !ok {
			return nil, errors.New("missing or spent input")
		}
		if coin.Height > height {
			return nil, errors.New("input created in a future block")
		}
		if coin.Coinbase && !Mature(coin.Height, height) {
			return nil, errors.New("immature coinbase")
		}
		var encoded bytes.Buffer
		if err := writeOutput(&encoded, coin.Output); err != nil {
			return nil, fmt.Errorf("invalid spent output: %w", err)
		}
		spent[i] = coin.Output
		totalIn.Add(totalIn, amountValue(coin.Output.Value))
		if totalIn.Cmp(SupplyCap()) > 0 {
			return nil, errors.New("input total exceeds supply cap")
		}
		if coin.Output.Kind == Hashlock {
			if contractInput >= 0 {
				return nil, errors.New("more than one contract input")
			}
			contractInput = i
		}
	}
	for i, out := range tx.Outputs {
		totalOut.Add(totalOut, amountValue(out.Value))
		if totalOut.Cmp(SupplyCap()) > 0 {
			return nil, errors.New("output total exceeds supply cap")
		}
		if out.Kind == Hashlock && out.Expiry <= height {
			return nil, errors.New("contract expiry is not in the future")
		}
		if i == 1 && out.Kind != Payment {
			return nil, errors.New("change must be a payment")
		}
	}
	if totalOut.Cmp(totalIn) > 0 {
		return nil, errors.New("output total exceeds inputs")
	}
	for i, in := range tx.Inputs {
		out := spent[i]
		key := out.Key
		switch {
		case out.Kind == Payment && in.Mode == SpendPayment:
		case out.Kind == Hashlock && in.Mode == SpendClaim:
			if height >= out.Expiry || sha256.Sum256(in.Secret[:]) != out.Hash {
				return nil, errors.New("invalid or expired claim")
			}
		case out.Kind == Hashlock && in.Mode == SpendRefund:
			if height < out.Expiry {
				return nil, errors.New("premature refund")
			}
			key = out.RefundKey
		default:
			return nil, errors.New("spend mode does not match output")
		}
		if i == contractInput {
			for _, destination := range tx.Outputs {
				if destination.Kind != Payment || destination.Key != key {
					return nil, errors.New("contract proceeds must go to authorized key")
				}
			}
		}
		publicKey, err := schnorr.ParsePubKey(key[:])
		if err != nil {
			return nil, errors.New("invalid spending public key")
		}
		signature, err := schnorr.ParseSignature(in.Signature[:])
		if err != nil {
			return nil, errors.New("invalid Schnorr signature encoding")
		}
		digest, err := SigningDigest(tx, spent, i, genesis)
		if err != nil {
			return nil, err
		}
		if !signature.Verify(digest[:], publicKey) {
			return nil, errors.New("invalid Schnorr signature")
		}
	}
	return totalIn.Sub(totalIn, totalOut), nil
}

// ApplyTransaction validates and atomically updates the caller's candidate
// UTXO view. It permits spending outputs from earlier transactions at height.
// The caller remains responsible for block-wide fee and coinbase validation.
func ApplyTransaction(tx Transaction, view map[Outpoint]Coin, height uint64, genesis [32]byte) (*big.Int, error) {
	if view == nil {
		return nil, errors.New("nil UTXO view")
	}
	fee, err := ValidateTransaction(tx, view, height, genesis)
	if err != nil {
		return nil, err
	}
	id, err := TransactionID(tx)
	if err != nil {
		return nil, err
	}
	for point := range view {
		if point.ID == id {
			return nil, errors.New("transaction ID has unspent outputs")
		}
	}
	for _, in := range tx.Inputs {
		delete(view, in.Previous)
	}
	for i, out := range tx.Outputs {
		view[Outpoint{ID: id, Index: uint32(i)}] = Coin{Output: out, Height: height}
	}
	return fee, nil
}
