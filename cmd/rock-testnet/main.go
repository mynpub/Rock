// Command rock-testnet runs the experimental UTXO testnet.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/mynpub/Rock/consensus"
	"github.com/mynpub/Rock/rxhash"
)

const maxChainBytes = 32 << 20

type node struct {
	mu     sync.Mutex
	chain  *consensus.Chain
	blocks [][]byte
	peers  []string
	path   string
	hasher *rxhash.Hasher
	client *http.Client
}

func now() uint64 {
	return uint64(time.Now().Unix())
}

func newNode(path string, peers []string, hasher *rxhash.Hasher) (*node, error) {
	n := &node{
		path: path, peers: peers, hasher: hasher,
		client: &http.Client{Timeout: 30 * time.Second},
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		genesis, err := consensus.EncodeBlock(consensus.DraftTestnet().Genesis)
		if err != nil {
			return nil, err
		}
		n.blocks = [][]byte{genesis}
		n.chain, err = validateChain(n.blocks, hasher)
		return n, err
	}
	if err != nil {
		return nil, err
	}
	n.blocks, err = decodeChain(data)
	if err != nil {
		return nil, fmt.Errorf("decode stored chain: %w", err)
	}
	n.chain, err = validateChain(n.blocks, hasher)
	if err != nil {
		return nil, fmt.Errorf("validate stored chain: %w", err)
	}
	return n, nil
}

func validateChain(blocks [][]byte, hasher *rxhash.Hasher) (*consensus.Chain, error) {
	if len(blocks) == 0 {
		return nil, errors.New("empty chain")
	}
	genesis, err := consensus.EncodeBlock(consensus.DraftTestnet().Genesis)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(blocks[0], genesis) {
		return nil, errors.New("wrong testnet genesis")
	}
	chain, err := consensus.NewChain(consensus.DraftTestnet(), hasher.Hash, now())
	if err != nil {
		return nil, err
	}
	for i, raw := range blocks[1:] {
		block, err := consensus.DecodeBlock(raw)
		if err != nil {
			return nil, fmt.Errorf("decode block %d: %w", i+1, err)
		}
		if err := chain.Append(block, now()); err != nil {
			return nil, fmt.Errorf("validate block %d: %w", i+1, err)
		}
	}
	return chain, nil
}

func encodeChain(blocks [][]byte) ([]byte, error) {
	var out bytes.Buffer
	for _, block := range blocks {
		if len(block) == 0 || len(block) > consensus.MaxBlockBytes || out.Len()+4+len(block) > maxChainBytes {
			return nil, errors.New("invalid or oversized chain")
		}
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(block)))
		out.Write(length[:])
		out.Write(block)
	}
	return out.Bytes(), nil
}

func decodeChain(data []byte) ([][]byte, error) {
	if len(data) == 0 || len(data) > maxChainBytes {
		return nil, errors.New("empty or oversized chain")
	}
	var blocks [][]byte
	for len(data) != 0 {
		if len(data) < 4 {
			return nil, errors.New("truncated block length")
		}
		length := binary.LittleEndian.Uint32(data[:4])
		data = data[4:]
		if length == 0 || length > consensus.MaxBlockBytes || uint64(length) > uint64(len(data)) {
			return nil, errors.New("invalid block length")
		}
		blocks = append(blocks, append([]byte(nil), data[:length]...))
		data = data[length:]
	}
	return blocks, nil
}

func saveChain(path string, blocks [][]byte) error {
	data, err := encodeChain(blocks)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".rock-chain-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func (n *node) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n.mu.Lock()
	height, hash, work := n.chain.Height(), n.chain.Tip(), n.chain.Work()
	n.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"height": height, "hash": hex.EncodeToString(hash[:]), "work": work.String()}); err != nil {
		log.Printf("write status: %v", err)
	}
}

func (n *node) getChain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n.mu.Lock()
	data, err := encodeChain(n.blocks)
	n.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := w.Write(data); err != nil {
		log.Printf("write chain: %v", err)
	}
}

func (n *node) adopt(blocks [][]byte) error {
	candidate, err := validateChain(blocks, n.hasher)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if candidate.Work().Cmp(n.chain.Work()) <= 0 {
		return nil
	}
	if err := saveChain(n.path, blocks); err != nil {
		return err
	}
	n.chain, n.blocks = candidate, blocks
	return nil
}

func (n *node) synchronize(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for _, peer := range n.peers {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, peer+"/chain", nil)
			if err != nil {
				log.Printf("invalid peer %s: %v", peer, err)
				continue
			}
			resp, err := n.client.Do(req)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("peer %s: %v", peer, err)
				}
				continue
			}
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				log.Printf("peer %s: HTTP %s", peer, resp.Status)
				continue
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxChainBytes+1))
			resp.Body.Close()
			if err == nil {
				var blocks [][]byte
				blocks, err = decodeChain(data)
				if err == nil {
					err = n.adopt(blocks)
				}
			}
			if err != nil {
				log.Printf("peer %s chain rejected: %v", peer, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func amountFromBig(value *big.Int) (consensus.Amount, error) {
	var out consensus.Amount
	if value.Sign() <= 0 || value.Cmp(consensus.SupplyCap()) > 0 {
		return out, errors.New("invalid payout")
	}
	raw := value.Bytes()
	for i := range raw {
		out[i] = raw[len(raw)-1-i]
	}
	return out, nil
}

func (n *node) mine(ctx context.Context, key [32]byte) {
	for ctx.Err() == nil {
		n.mu.Lock()
		height := n.chain.Height() + 1
		tip := n.chain.Tip()
		bits, err := n.chain.NextBits()
		if err == nil {
			var median uint64
			median, err = n.chain.MedianTimePast()
			if err == nil && median == math.MaxUint64 {
				err = errors.New("median timestamp overflow")
			}
			if err == nil {
				n.mu.Unlock()
				if err := n.mineTemplate(ctx, key, height, tip, bits, median); err != nil {
					log.Printf("mining: %v", err)
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Second):
					}
				}
				continue
			}
		}
		n.mu.Unlock()
		log.Printf("mining template: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (n *node) mineTemplate(ctx context.Context, miner [32]byte, height uint64, tip [32]byte, bits uint32, median uint64) error {
	payout := consensus.Subsidy(height)
	cb := consensus.Coinbase{Version: consensus.CoinbaseVersion, Data: consensus.HeightPrefix(height)}
	if payout.Sign() != 0 {
		amount, err := amountFromBig(payout)
		if err != nil {
			return err
		}
		cb.Outputs = []consensus.Output{{Value: amount, Key: miner}}
	}
	block := consensus.Block{
		Header:   consensus.Header{Version: consensus.BlockVersion, PreviousHash: tip, Bits: bits, Timestamp: max(now(), median+1)},
		Coinbase: cb,
	}
	var err error
	block.Header.MerkleRoot, err = consensus.BlockMerkleRoot(block)
	if err != nil {
		return err
	}
	n.mu.Lock()
	if n.chain.Tip() != tip {
		n.mu.Unlock()
		return nil
	}
	key, err := n.chain.NextKey()
	n.mu.Unlock()
	if err != nil {
		return err
	}
	for nonce := uint64(0); nonce <= math.MaxUint32; nonce++ {
		if ctx.Err() != nil {
			return nil
		}
		block.Header.Nonce = uint32(nonce)
		rawHeader, err := consensus.EncodeHeader(block.Header)
		if err != nil {
			return err
		}
		hash, err := n.hasher.Hash(key, rawHeader)
		if err != nil {
			return err
		}
		valid, err := consensus.MeetsTarget(hash, bits)
		if err != nil {
			return err
		}
		if valid {
			return n.acceptMined(block, tip)
		}
		if nonce%32 == 0 {
			n.mu.Lock()
			stale := n.chain.Tip() != tip
			n.mu.Unlock()
			if stale {
				return nil
			}
		}
	}
	return errors.New("nonce space exhausted; restart with a new timestamp")
}

func (n *node) acceptMined(block consensus.Block, tip [32]byte) error {
	raw, err := consensus.EncodeBlock(block)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.chain.Tip() != tip {
		return nil
	}
	blocks := append(append([][]byte(nil), n.blocks...), raw)
	candidate := n.chain.Fork()
	if err := candidate.Append(block, now()); err != nil {
		return err
	}
	if err := saveChain(n.path, blocks); err != nil {
		return err
	}
	n.chain, n.blocks = candidate, blocks
	log.Printf("mined height %d", candidate.Height())
	return nil
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8082", "loopback listen address")
	data := flag.String("data", "rock-draft-testnet.dat", "chain file")
	peerList := flag.String("peers", "", "comma-separated trusted peer URLs")
	miner := flag.String("miner", "", "32-byte x-only public key in hex")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("draft testnet listens on loopback IPs only")
	}
	var minerKey [32]byte
	if *miner != "" {
		raw, err := hex.DecodeString(*miner)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != *miner {
			return errors.New("miner key must be 32 bytes of lowercase hex")
		}
		copy(minerKey[:], raw)
	}
	var peers []string
	for _, peer := range strings.Split(*peerList, ",") {
		if peer = strings.TrimSpace(peer); peer != "" {
			peers = append(peers, strings.TrimRight(peer, "/"))
		}
	}
	if *miner != "" {
		if _, err := schnorr.ParsePubKey(minerKey[:]); err != nil {
			return errors.New("miner key is not a valid BIP-340 public key")
		}
	}
	hasher, err := rxhash.New()
	if err != nil {
		return err
	}
	defer hasher.Close()
	n, err := newNode(*data, peers, hasher)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		n.synchronize(ctx)
	}()
	if *miner != "" {
		workers.Add(1)
		go func() {
			defer workers.Done()
			n.mine(ctx, minerKey)
		}()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", n.status)
	mux.HandleFunc("/chain", n.getChain)
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("draft testnet listening at %s, height %d", *listen, n.chain.Height())
	err = server.ListenAndServe()
	cancel()
	workers.Wait()
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
