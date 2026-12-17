package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testKey(n byte) (*secp256k1.PrivateKey, string) {
	raw := make([]byte, 32)
	raw[31] = n
	key := secp256k1.PrivKeyFromBytes(raw)
	return key, address(key.PubKey().SerializeCompressed())
}

func signed(t *testing.T, key *secp256k1.PrivateKey, tx Transaction) Transaction {
	t.Helper()
	tx.From = address(key.PubKey().SerializeCompressed())
	result, err := signTransaction(key, tx)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestHTLCClaimAndRefund(t *testing.T) {
	alice, from := testKey(1)
	bob, to := testKey(2)
	mallory, _ := testKey(3)
	secret := bytes.Repeat([]byte{7}, 32)
	hash := sha256.Sum256(secret)
	lock := signed(t, alice, Transaction{
		Type: "lock", To: to, Amount: 20, Nonce: 1,
		Hashlock: hex.EncodeToString(hash[:]), Expiry: 10,
	})
	id, err := contractID(lock)
	if err != nil {
		t.Fatal(err)
	}
	claim := Transaction{Type: "claim", Contract: id, Secret: hex.EncodeToString(secret), Nonce: 1}
	refund := Transaction{Type: "refund", Contract: id, Nonce: 2}

	makeState := func() *State {
		s := newState()
		s.credit(from, 50)
		if err := s.apply(lock, 2); err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Run("claim", func(t *testing.T) {
		s := makeState()
		badSecret := claim
		badSecret.Secret = strings.Repeat("00", 32)
		if err := s.apply(signed(t, bob, badSecret), 9); err == nil {
			t.Fatal("wrong secret accepted")
		}
		if err := s.apply(signed(t, mallory, claim), 9); err == nil {
			t.Fatal("unauthorized claimant accepted")
		}
		if err := s.apply(signed(t, bob, claim), 10); err == nil {
			t.Fatal("claim accepted at expiry")
		}
		if err := s.apply(signed(t, bob, claim), 9); err != nil {
			t.Fatal(err)
		}
		if s.balance(from).Int64() != 30 || s.balance(to).Int64() != 20 {
			t.Fatalf("wrong balances: %#v", s.balances)
		}
		if err := s.apply(signed(t, alice, refund), 10); err == nil {
			t.Fatal("claimed contract refunded")
		}
	})
	t.Run("refund", func(t *testing.T) {
		s := makeState()
		if err := s.apply(signed(t, alice, refund), 9); err == nil {
			t.Fatal("early refund accepted")
		}
		unauthorized := refund
		unauthorized.Nonce = 1
		if err := s.apply(signed(t, mallory, unauthorized), 10); err == nil {
			t.Fatal("unauthorized refund accepted")
		}
		if err := s.apply(signed(t, alice, refund), 10); err != nil {
			t.Fatal(err)
		}
		if s.balance(from).Int64() != 50 {
			t.Fatalf("wrong refund balance: %d", s.balances[from])
		}
		if err := s.apply(signed(t, bob, claim), 9); err == nil {
			t.Fatal("refunded contract claimed")
		}
	})
	t.Run("invalid lock and hidden data", func(t *testing.T) {
		s := newState()
		s.credit(from, 50)
		if err := s.apply(lock, 10); err == nil {
			t.Fatal("expired lock accepted")
		}
		altered := lock
		altered.Expiry++
		if err := s.apply(altered, 2); err == nil {
			t.Fatal("unsigned expiry accepted")
		}
		altered = lock
		altered.Secret = strings.Repeat("00", 32)
		altered = signed(t, alice, altered)
		if err := s.apply(altered, 2); err == nil {
			t.Fatal("lock with extra data accepted")
		}
	})
}

func TestPendingHTLCExpiresAtNextHeight(t *testing.T) {
	alice, from := testKey(1)
	bob, to := testKey(2)
	secret := bytes.Repeat([]byte{8}, 32)
	hash := sha256.Sum256(secret)
	lock := signed(t, alice, Transaction{
		Type: "lock", To: to, Amount: 20, Nonce: 1,
		Hashlock: hex.EncodeToString(hash[:]), Expiry: 3,
	})
	id, _ := contractID(lock)
	claim := signed(t, bob, Transaction{Type: "claim", Nonce: 1, Contract: id, Secret: hex.EncodeToString(secret)})
	chain := []Block{genesis(), {Height: 1, Miner: from}, {Height: 2, Miner: from, Transactions: []Transaction{lock}}}
	pending, err := validPending(chain, []Transaction{claim})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatal("expired claim remained in mempool")
	}
}

func TestPendingClaimSurvivesLockConfirmation(t *testing.T) {
	alice, from := testKey(1)
	bob, to := testKey(2)
	secret := bytes.Repeat([]byte{4}, 32)
	hash := sha256.Sum256(secret)
	lock := signed(t, alice, Transaction{
		Type: "lock", To: to, Amount: 20, Nonce: 1,
		Hashlock: hex.EncodeToString(hash[:]), Expiry: 10,
	})
	id, err := contractID(lock)
	if err != nil {
		t.Fatal(err)
	}
	claim := signed(t, bob, Transaction{Type: "claim", Contract: id, Secret: hex.EncodeToString(secret), Nonce: 1})
	chain := []Block{genesis(), {Height: 1, Miner: from}, {Height: 2, Miner: from, Transactions: []Transaction{lock}}}
	pending, err := validPending(chain, []Transaction{lock, claim})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0] != claim {
		t.Fatal("confirmation did not retain the valid dependent claim")
	}
}

func TestSameHashLocksRemainDistinct(t *testing.T) {
	alice, from := testKey(1)
	bob, to := testKey(2)
	secret := bytes.Repeat([]byte{5}, 32)
	hash := sha256.Sum256(secret)
	state := newState()
	state.credit(from, 50)
	lock := Transaction{Type: "lock", To: to, Amount: 10, Hashlock: hex.EncodeToString(hash[:]), Expiry: 8}
	lock.Nonce = 1
	first := signed(t, alice, lock)
	lock.Nonce = 2
	second := signed(t, alice, lock)
	firstID, err := contractID(first)
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := contractID(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstID == secondID {
		t.Fatal("contracts with different nonces have the same ID")
	}
	if err := state.apply(first, 1); err != nil {
		t.Fatal(err)
	}
	if err := state.apply(second, 1); err != nil {
		t.Fatal(err)
	}
	claim := signed(t, bob, Transaction{Type: "claim", Contract: firstID, Secret: hex.EncodeToString(secret), Nonce: 1})
	if err := state.apply(claim, 2); err != nil {
		t.Fatal(err)
	}
	if _, ok := state.contracts[secondID]; !ok {
		t.Fatal("claim consumed an unrelated contract")
	}
}

func TestClaimDoesNotOverflowBalance(t *testing.T) {
	alice, from := testKey(1)
	bob, to := testKey(2)
	secret := bytes.Repeat([]byte{6}, 32)
	hash := sha256.Sum256(secret)
	state := newState()
	state.credit(from, 10)
	state.balance(to).SetInt64(math.MaxInt64)
	lock := signed(t, alice, Transaction{
		Type: "lock", To: to, Amount: 10, Nonce: 1,
		Hashlock: hex.EncodeToString(hash[:]), Expiry: 8,
	})
	id, err := contractID(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.apply(lock, 1); err != nil {
		t.Fatal(err)
	}
	claim := signed(t, bob, Transaction{Type: "claim", Contract: id, Secret: hex.EncodeToString(secret), Nonce: 1})
	if err := state.apply(claim, 2); err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Add(big.NewInt(math.MaxInt64), big.NewInt(10))
	if state.balance(to).Cmp(want) != 0 {
		t.Fatalf("got %s, want %s", state.balance(to), want)
	}
}

func TestRejectUnknownTransactionData(t *testing.T) {
	n := &Node{chain: []Block{genesis()}}
	request := httptest.NewRequest(http.MethodPost, "/transactions", strings.NewReader(`{"extra":"data"}`))
	response := httptest.NewRecorder()
	n.submitTransaction(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown transaction field accepted: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/transactions", strings.NewReader(`{} {}`))
	response = httptest.NewRecorder()
	n.submitTransaction(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("trailing data accepted: %d", response.Code)
	}
}

func TestOldTestnetChainRejected(t *testing.T) {
	n := &Node{}
	old := genesis()
	old.Hash = "rock-testnet-genesis-v1"
	if err := n.validateChain([]Block{old}); err == nil {
		t.Fatal("old testnet genesis accepted")
	}
}

func TestStateRebuildIncludesContracts(t *testing.T) {
	alice, from := testKey(1)
	_, to := testKey(2)
	hash := sha256.Sum256(bytes.Repeat([]byte{9}, 32))
	lock := signed(t, alice, Transaction{Type: "lock", To: to, Amount: 20, Nonce: 1, Hashlock: hex.EncodeToString(hash[:]), Expiry: 10})
	id, _ := contractID(lock)
	chain := []Block{genesis(), {Height: 1, Miner: from}, {Height: 2, Miner: from, Transactions: []Transaction{lock}}}
	raw, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []Block
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	state, err := stateForChain(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if state.contracts[id].Amount != 20 || state.balance(from).Int64() != 80 {
		t.Fatal("contract or balance not recovered from chain")
	}
}
