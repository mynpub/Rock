package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const (
	blockReward = int64(50)
	genesisHash = "rock-testnet-genesis-v2"
)

type Transaction struct {
	Type     string `json:"type,omitempty"`
	From     string `json:"from"`
	To       string `json:"to,omitempty"`
	Amount   int64  `json:"amount,omitempty"`
	Nonce    uint64 `json:"nonce"`
	Hashlock string `json:"hashlock,omitempty"`
	Expiry   uint64 `json:"expiry,omitempty"`
	Contract string `json:"contract,omitempty"`
	Secret   string `json:"secret,omitempty"`
	PubKey   string `json:"pubkey"`
	Sig      string `json:"sig"`
}

type txPayload struct {
	Network  string `json:"network"`
	Type     string `json:"type,omitempty"`
	From     string `json:"from"`
	To       string `json:"to,omitempty"`
	Amount   int64  `json:"amount,omitempty"`
	Nonce    uint64 `json:"nonce"`
	Hashlock string `json:"hashlock,omitempty"`
	Expiry   uint64 `json:"expiry,omitempty"`
	Contract string `json:"contract,omitempty"`
	Secret   string `json:"secret,omitempty"`
}

type Contract struct {
	From     string
	To       string
	Amount   int64
	Hashlock string
	Expiry   uint64
}

type State struct {
	balances  map[string]*big.Int
	nonces    map[string]uint64
	contracts map[string]Contract
}

type Block struct {
	Height       int           `json:"height"`
	PreviousHash string        `json:"previous_hash"`
	Timestamp    int64         `json:"timestamp"`
	Miner        string        `json:"miner"`
	Nonce        uint64        `json:"nonce"`
	Transactions []Transaction `json:"transactions"`
	Hash         string        `json:"hash"`
}

type blockHeader struct {
	Height       int           `json:"height"`
	PreviousHash string        `json:"previous_hash"`
	Timestamp    int64         `json:"timestamp"`
	Miner        string        `json:"miner"`
	Nonce        uint64        `json:"nonce"`
	Transactions []Transaction `json:"transactions"`
}

type wallet struct {
	PrivateKey string `json:"private_key"`
}

type Node struct {
	chain []Block
	pool  []Transaction
	peers []string
	data  string
	pow   *RandomX
	mu    sync.Mutex
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "send":
		err = send(os.Args[2:])
	case "lock", "claim", "refund":
		err = swap(os.Args[1], os.Args[2:])
	case "secret":
		err = newSecret(os.Args[2:])
	case "node":
		err = runNode(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rock {keygen|send|secret|lock|claim|refund|node} [flags]")
}

func keygen(args []string) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := flags.String("out", "rock-key.json", "wallet file to create")
	if err := flags.Parse(args); err != nil {
		return err
	}
	key, err := secp256k1.GeneratePrivateKeyFromRand(rand.Reader)
	if err != nil {
		return err
	}
	raw := key.Serialize()
	if err := writeNewWallet(*out, wallet{PrivateKey: hex.EncodeToString(raw)}); err != nil {
		return err
	}
	fmt.Println(address(key.PubKey().SerializeCompressed()))
	return nil
}

func send(args []string) error {
	flags := flag.NewFlagSet("send", flag.ContinueOnError)
	keyPath := flags.String("key", "rock-key.json", "wallet file")
	nodeURL := flags.String("node", "http://127.0.0.1:8080", "node URL")
	to := flags.String("to", "", "recipient address")
	amount := flags.Int64("amount", 0, "whole ROCK units")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !validAddress(*to) || *amount <= 0 {
		return errors.New("provide a valid -to address and positive -amount")
	}
	return submit(*keyPath, *nodeURL, Transaction{To: *to, Amount: *amount})
}

func newSecret(args []string) error {
	flags := flag.NewFlagSet("secret", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("secret takes no arguments")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	hash := sha256.Sum256(secret[:])
	fmt.Fprintf(os.Stderr, "SHA-256 hashlock: %x\nKeep the secret private until claiming.\n", hash)
	fmt.Printf("%x\n", secret)
	return nil
}

func swap(kind string, args []string) error {
	flags := flag.NewFlagSet(kind, flag.ContinueOnError)
	keyPath := flags.String("key", "rock-key.json", "wallet file")
	nodeURL := flags.String("node", "http://127.0.0.1:8080", "node URL")
	var tx Transaction
	tx.Type = kind
	switch kind {
	case "lock":
		flags.StringVar(&tx.To, "to", "", "recipient address")
		flags.Int64Var(&tx.Amount, "amount", 0, "whole ROCK units")
		flags.StringVar(&tx.Hashlock, "hash", "", "32-byte SHA-256 hashlock in lowercase hex")
		flags.Uint64Var(&tx.Expiry, "expiry", 0, "refund block height")
	case "claim":
		flags.StringVar(&tx.Contract, "contract", "", "contract ID")
	case "refund":
		flags.StringVar(&tx.Contract, "contract", "", "contract ID")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if kind == "claim" {
		input, err := io.ReadAll(io.LimitReader(os.Stdin, 66))
		if err != nil {
			return err
		}
		if len(input) > 65 {
			return errors.New("secret must be exactly 64 lowercase hex characters")
		}
		tx.Secret = strings.TrimSuffix(string(input), "\n")
	}
	if err := validateFields(tx, false); err != nil {
		return err
	}
	return submit(*keyPath, *nodeURL, tx)
}

func submit(keyPath, nodeURL string, tx Transaction) error {
	var w wallet
	if err := readJSON(keyPath, &w); err != nil {
		return err
	}
	raw, err := hex.DecodeString(w.PrivateKey)
	if err != nil || len(raw) != 32 {
		return errors.New("wallet has an invalid private key")
	}
	key := secp256k1.PrivKeyFromBytes(raw)
	if key.Key.IsZero() || !bytes.Equal(key.Serialize(), raw) {
		return errors.New("wallet has an invalid private key")
	}
	defer key.Zero()
	chain, err := fetchChain(strings.TrimRight(nodeURL, "/"))
	if err != nil {
		return err
	}
	if len(chain) == 0 || chain[0].Hash != genesisHash {
		return errors.New("node is not on Rock testnet v2")
	}
	from := address(key.PubKey().SerializeCompressed())
	var nonce uint64
	for _, block := range chain {
		for _, tx := range block.Transactions {
			if tx.From == from && tx.Nonce > nonce {
				nonce = tx.Nonce
			}
		}
	}
	tx.From = from
	tx.Nonce = nonce + 1
	tx, err = signTransaction(key, tx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(strings.TrimRight(nodeURL, "/")+"/transactions", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		message, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("node rejected transaction: %s", strings.TrimSpace(string(message)))
	}
	if tx.Type == "lock" {
		id, err := contractID(tx)
		if err != nil {
			return err
		}
		fmt.Printf("contract ID: %s\n", id)
	} else {
		fmt.Println("transaction accepted")
	}
	return nil
}

func runNode(args []string) error {
	flags := flag.NewFlagSet("node", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	data := flags.String("data", "rock-chain.json", "chain file")
	miner := flags.String("miner", "", "address to mine to; mining is off when empty")
	peerList := flags.String("peers", "", "comma-separated peer URLs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *miner != "" && !validAddress(*miner) {
		return errors.New("invalid miner address")
	}
	pow, err := NewRandomX()
	if err != nil {
		return err
	}
	peers := splitPeers(*peerList)
	node := &Node{chain: []Block{genesis()}, peers: peers, data: *data, pow: pow}
	if err := node.load(); err != nil {
		return err
	}
	log.Printf("Rock testnet node listening on %s at height %d", *listen, len(node.chain)-1)
	go node.syncPeers()
	if *miner != "" {
		go node.mine(*miner)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", node.status)
	mux.HandleFunc("/chain", node.getChain)
	mux.HandleFunc("/transactions", node.submitTransaction)
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return server.ListenAndServe()
}

func genesis() Block {
	return Block{Height: 0, PreviousHash: "", Timestamp: 0, Hash: genesisHash}
}

func address(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func validAddress(value string) bool {
	return validHash(value)
}

func validHash(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == value
}

func payload(tx Transaction) ([]byte, error) {
	return json.Marshal(txPayload{
		Network: genesisHash, Type: tx.Type, From: tx.From, To: tx.To,
		Amount: tx.Amount, Nonce: tx.Nonce, Hashlock: tx.Hashlock, Expiry: tx.Expiry,
		Contract: tx.Contract, Secret: tx.Secret,
	})
}

func signTransaction(key *secp256k1.PrivateKey, tx Transaction) (Transaction, error) {
	tx.PubKey = hex.EncodeToString(key.PubKey().SerializeCompressed())
	data, err := payload(tx)
	if err != nil {
		return tx, err
	}
	digest := sha256.Sum256(data)
	tx.Sig = hex.EncodeToString(ecdsa.SignCompact(key, digest[:], true))
	return tx, nil
}

func validateFields(tx Transaction, signed bool) error {
	if signed && (!validAddress(tx.From) || tx.Nonce == 0) {
		return errors.New("invalid transaction fields")
	}
	switch tx.Type {
	case "":
		if !validAddress(tx.To) || tx.Amount <= 0 || tx.Hashlock != "" ||
			tx.Expiry != 0 || tx.Contract != "" || tx.Secret != "" {
			return errors.New("invalid transfer fields")
		}
	case "lock":
		if !validAddress(tx.To) || tx.Amount <= 0 || !validHash(tx.Hashlock) ||
			tx.Expiry == 0 || tx.Contract != "" || tx.Secret != "" {
			return errors.New("invalid lock fields")
		}
	case "claim":
		if !validHash(tx.Contract) || !validHash(tx.Secret) || tx.To != "" ||
			tx.Amount != 0 || tx.Hashlock != "" || tx.Expiry != 0 {
			return errors.New("invalid claim fields")
		}
	case "refund":
		if !validHash(tx.Contract) || tx.Secret != "" || tx.To != "" ||
			tx.Amount != 0 || tx.Hashlock != "" || tx.Expiry != 0 {
			return errors.New("invalid refund fields")
		}
	default:
		return errors.New("unknown transaction type")
	}
	return nil
}

func contractID(tx Transaction) (string, error) {
	data, err := payload(tx)
	if err != nil {
		return "", err
	}
	id := sha256.Sum256(data)
	return hex.EncodeToString(id[:]), nil
}

func verifyTransaction(tx Transaction) error {
	if err := validateFields(tx, true); err != nil {
		return err
	}
	pub, err := hex.DecodeString(tx.PubKey)
	if err != nil || hex.EncodeToString(pub) != tx.PubKey {
		return errors.New("invalid public key")
	}
	parsed, err := secp256k1.ParsePubKey(pub)
	if err != nil || !bytes.Equal(parsed.SerializeCompressed(), pub) || address(pub) != tx.From {
		return errors.New("public key does not match sender")
	}
	sig, err := hex.DecodeString(tx.Sig)
	if err != nil || len(sig) != 65 || hex.EncodeToString(sig) != tx.Sig {
		return errors.New("invalid signature")
	}
	var r, s secp256k1.ModNScalar
	if sig[0] < 31 || sig[0] > 34 || r.SetByteSlice(sig[1:33]) || r.IsZero() ||
		s.SetByteSlice(sig[33:]) || s.IsZero() || s.IsOverHalfOrder() {
		return errors.New("noncanonical signature")
	}
	data, err := payload(tx)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	recovered, compressed, err := ecdsa.RecoverCompact(sig, digest[:])
	if err != nil || !compressed || !bytes.Equal(recovered.SerializeCompressed(), pub) {
		return errors.New("invalid transaction signature")
	}
	return nil
}

func headerBytes(block Block) ([]byte, error) {
	return json.Marshal(blockHeader{
		Height: block.Height, PreviousHash: block.PreviousHash, Timestamp: block.Timestamp,
		Miner: block.Miner, Nonce: block.Nonce, Transactions: block.Transactions,
	})
}

func (n *Node) validateChain(chain []Block) error {
	if len(chain) == 0 || chain[0].Height != 0 || chain[0].PreviousHash != "" ||
		chain[0].Timestamp != 0 || chain[0].Miner != "" || chain[0].Nonce != 0 ||
		len(chain[0].Transactions) != 0 || chain[0].Hash != genesisHash {
		return errors.New("invalid genesis block")
	}
	state := newState()
	for i := 1; i < len(chain); i++ {
		block, previous := chain[i], chain[i-1]
		if block.Height != i || block.PreviousHash != previous.Hash || !validAddress(block.Miner) ||
			block.Timestamp <= previous.Timestamp || block.Timestamp > time.Now().Add(2*time.Minute).Unix() {
			return fmt.Errorf("invalid block metadata at height %d", i)
		}
		header, err := headerBytes(block)
		if err != nil {
			return err
		}
		hash := n.pow.Hash(header)
		if hash[0]&0xf0 != 0 || hex.EncodeToString(hash[:]) != block.Hash {
			return fmt.Errorf("invalid proof of work at height %d", i)
		}
		for _, tx := range block.Transactions {
			if err := state.apply(tx, uint64(i)); err != nil {
				return fmt.Errorf("invalid transaction at height %d: %w", i, err)
			}
		}
		state.credit(block.Miner, blockReward)
	}
	return nil
}

func newState() *State {
	return &State{
		balances: make(map[string]*big.Int), nonces: make(map[string]uint64),
		contracts: make(map[string]Contract),
	}
}

func (s *State) apply(tx Transaction, height uint64) error {
	if err := verifyTransaction(tx); err != nil {
		return err
	}
	if s.nonces[tx.From] == math.MaxUint64 || tx.Nonce != s.nonces[tx.From]+1 {
		return errors.New("incorrect nonce")
	}
	switch tx.Type {
	case "", "lock":
		if s.balance(tx.From).Cmp(big.NewInt(tx.Amount)) < 0 {
			return errors.New("insufficient balance")
		}
		if tx.Type == "" {
			if tx.From != tx.To {
				s.balance(tx.From).Sub(s.balance(tx.From), big.NewInt(tx.Amount))
				s.credit(tx.To, tx.Amount)
			}
		} else {
			if tx.Expiry <= height {
				return errors.New("lock expiry must be after the containing block")
			}
			id, err := contractID(tx)
			if err != nil {
				return err
			}
			if _, exists := s.contracts[id]; exists {
				return errors.New("contract already exists")
			}
			s.balance(tx.From).Sub(s.balance(tx.From), big.NewInt(tx.Amount))
			s.contracts[id] = Contract{
				From: tx.From, To: tx.To, Amount: tx.Amount,
				Hashlock: tx.Hashlock, Expiry: tx.Expiry,
			}
		}
	case "claim", "refund":
		contract, exists := s.contracts[tx.Contract]
		if !exists {
			return errors.New("contract not found or already spent")
		}
		if tx.Type == "claim" {
			if tx.From != contract.To || height >= contract.Expiry {
				return errors.New("claim not authorized or contract expired")
			}
			secret, _ := hex.DecodeString(tx.Secret)
			hash := sha256.Sum256(secret)
			if hex.EncodeToString(hash[:]) != contract.Hashlock {
				return errors.New("secret does not match hashlock")
			}
		} else if tx.From != contract.From || height < contract.Expiry {
			return errors.New("refund not authorized or contract not expired")
		}
		s.credit(tx.From, contract.Amount)
		delete(s.contracts, tx.Contract)
	}
	s.nonces[tx.From] = tx.Nonce
	return nil
}

func (s *State) balance(address string) *big.Int {
	if s.balances[address] == nil {
		s.balances[address] = new(big.Int)
	}
	return s.balances[address]
}

func (s *State) credit(address string, amount int64) {
	s.balance(address).Add(s.balance(address), big.NewInt(amount))
}

func (n *Node) load() error {
	var chain []Block
	if err := readJSON(n.data, &chain); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := n.validateChain(chain); err != nil {
		return fmt.Errorf("stored chain is invalid: %w", err)
	}
	n.chain = chain
	return nil
}

func (n *Node) save(chain []Block) error {
	return writeJSON(n.data, chain, 0600)
}

func writeJSON(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

func writeNewWallet(path string, value wallet) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	return file.Close()
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func (n *Node) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	writeResponse(w, map[string]any{"height": len(n.chain) - 1, "hash": n.chain[len(n.chain)-1].Hash})
}

func (n *Node) getChain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n.mu.Lock()
	chain := append([]Block(nil), n.chain...)
	n.mu.Unlock()
	writeResponse(w, chain)
}

func (n *Node) submitTransaction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var tx Transaction
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&tx); err != nil {
		http.Error(w, "invalid transaction: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "invalid trailing transaction data", http.StatusBadRequest)
		return
	}
	n.mu.Lock()
	state, err := stateForChain(n.chain)
	if err != nil {
		n.mu.Unlock()
		http.Error(w, "node has invalid chain state", http.StatusInternalServerError)
		return
	}
	for _, pending := range n.pool {
		if err := state.apply(pending, uint64(len(n.chain))); err != nil {
			n.mu.Unlock()
			http.Error(w, "node has invalid pending transaction", http.StatusInternalServerError)
			return
		}
	}
	if err := state.apply(tx, uint64(len(n.chain))); err != nil {
		n.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	n.pool = append(n.pool, tx)
	n.mu.Unlock()
	w.WriteHeader(http.StatusAccepted)
}

func stateForChain(chain []Block) (*State, error) {
	state := newState()
	for _, block := range chain[1:] {
		for _, tx := range block.Transactions {
			if err := state.apply(tx, uint64(block.Height)); err != nil {
				return nil, err
			}
		}
		state.credit(block.Miner, blockReward)
	}
	return state, nil
}

func validPending(chain []Block, pool []Transaction) ([]Transaction, error) {
	state, err := stateForChain(chain)
	if err != nil {
		return nil, err
	}
	valid := make([]Transaction, 0, len(pool))
	for _, tx := range pool {
		if err := state.apply(tx, uint64(len(chain))); err == nil {
			valid = append(valid, tx)
		}
	}
	return valid, nil
}

func (n *Node) mine(miner string) {
	for {
		n.mu.Lock()
		chain := append([]Block(nil), n.chain...)
		txs := append([]Transaction(nil), n.pool...)
		n.mu.Unlock()

		block := Block{
			Height: len(chain), PreviousHash: chain[len(chain)-1].Hash,
			Timestamp: max(time.Now().Unix(), chain[len(chain)-1].Timestamp+1),
			Miner:     miner, Transactions: txs,
		}
		for nonce := uint64(0); ; nonce++ {
			block.Nonce = nonce
			header, err := headerBytes(block)
			if err != nil {
				log.Printf("encode block: %v", err)
				break
			}
			hash := n.pow.Hash(header)
			if hash[0]&0xf0 == 0 {
				block.Hash = hex.EncodeToString(hash[:])
				if err := n.addBlock(chain, block); err != nil {
					log.Printf("add mined block: %v", err)
				}
				break
			}
			if nonce%32 == 0 {
				n.mu.Lock()
				stale := n.chain[len(n.chain)-1].Hash != block.PreviousHash
				n.mu.Unlock()
				if stale {
					break
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (n *Node) addBlock(base []Block, block Block) error {
	chain := append(append([]Block(nil), base...), block)
	if err := n.validateChain(chain); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.chain[len(n.chain)-1].Hash != block.PreviousHash {
		return errors.New("chain advanced while mining")
	}
	pool, err := validPending(chain, n.pool)
	if err != nil {
		return err
	}
	if err := n.save(chain); err != nil {
		return err
	}
	n.chain = chain
	n.pool = pool
	return nil
}

func (n *Node) syncPeers() {
	for {
		for _, peer := range n.peers {
			chain, err := fetchChain(peer)
			if err != nil {
				log.Printf("sync %s: %v", peer, err)
				continue
			}
			if err := n.adopt(chain); err != nil {
				log.Printf("reject chain from %s: %v", peer, err)
			}
		}
		time.Sleep(2 * time.Second)
	}
}

func (n *Node) adopt(candidate []Block) error {
	n.mu.Lock()
	current := append([]Block(nil), n.chain...)
	n.mu.Unlock()
	if !betterChain(candidate, current) {
		return nil
	}
	if err := n.validateChain(candidate); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !betterChain(candidate, n.chain) {
		return nil
	}
	pool, err := validPending(candidate, n.pool)
	if err != nil {
		return err
	}
	if err := n.save(candidate); err != nil {
		return err
	}
	n.chain = candidate
	n.pool = pool
	return nil
}

func betterChain(candidate, current []Block) bool {
	if len(candidate) > len(current) {
		return true
	}
	return len(candidate) == len(current) && len(candidate) > 0 &&
		candidate[len(candidate)-1].Hash < current[len(current)-1].Hash
}

func fetchChain(peer string) ([]Block, error) {
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(strings.TrimRight(peer, "/") + "/chain")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	var chain []Block
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&chain); err != nil {
		return nil, err
	}
	return chain, nil
}

func writeResponse(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write HTTP response: %v", err)
	}
}

func splitPeers(value string) []string {
	var peers []string
	for _, peer := range strings.Split(value, ",") {
		if peer = strings.TrimSpace(peer); peer != "" {
			peers = append(peers, strings.TrimRight(peer, "/"))
		}
	}
	return peers
}
