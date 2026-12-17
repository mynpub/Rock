# Rock consensus: design draft

**Status: experimental, incomplete, unaudited, and not launch-ready.**
This draft records intended mainnet rules and local policy discussed with the
project owner. The existing v2 prototype uses different consensus rules,
including ECDSA signatures, account balances, whole-unit amounts, a fixed
RandomX key, and fixed difficulty. It must not be used as an implementation of
this draft or for valuable assets.

The `consensus` Go package contains draft calculations, proposed header and
ordinary-transaction encodings, and a standalone block/UTXO validator. The
separate `cmd/rock-testnet` program connects this draft to a fixed testnet
genesis, persistent chain, mining and peer synchronization. It does not yet
accept or relay transactions and is not a functional swap network. Completing
this design requires the missing wallet and transaction functionality,
test vectors, independent review, and security review before a mainnet launch.

## Money and issuance

- One Rock has 10^18 indivisible units. Amounts use unsigned 16-byte integers.
  Transaction values and input/output sums may not exceed 210,000,000,000,000
  Rock. Arithmetic must be checked.
- Genesis has no reward, allocation, or spendable outputs. It has a coinbase
  carrying the headline and no ordinary transactions.
- Maximum subsidy is 500,000,000 Rock at heights 1 through 210,000, and halves
  every 210,000 rewarded blocks. At height `h >= 1`, the subsidy in smallest
  units is `floor((500000000 * 10^18) / 2^floor((h-1)/210000))`. It eventually
  becomes zero, with no tail emission. The first halving is at height 210,001.
- Even if every subsidy is claimed, the total is
  209,999,999,999,999.999999999993070000 Rock: 0.00000000000693 Rock below
  the cap. A miner may claim less than the available subsidy and fees.
- An output must have positive value, except that a coinbase may have no
  outputs. A transaction's fee is the sum of input values minus the sum of
  output values; it must not be negative. Subsidy plus total block fees and
  coinbase payouts must be checked against the cap. Coinbase payouts may not
  exceed subsidy plus fees.

## Blocks and proof of work

- RandomX is the proof-of-work algorithm. A block's identifier is its RandomX
  proof-of-work hash. Interpret hash bytes as a little-endian integer; the hash
  must be less than or equal to the block's target.
- The mainnet initial compact target is `0x1e02cbd3`, corresponding to about
  6,000,031 hashes per block on average. Compact targets use Bitcoin-style
  encoding; reject zero, negative, overflowed and noncanonical encodings.
  The maximum canonical target is `0x2100ffff`. A header's target must equal
  the target computed for its parent chain.
- Target block interval is 600 seconds. Retarget every 2,016 blocks using the
  first and last timestamps of the preceding 2,016-block period, compared to
  1,209,600 seconds; clamp elapsed time to one-quarter through four times that
  interval. Round the resulting target down through compact encoding and cap
  it at the maximum target. The minimum positive target is one.
- Select the valid chain with greatest cumulative work, where each block
  contributes `floor(2^256 / (target + 1))`. Count genesis work. For equal
  work, keep the valid chain seen first. There is no fixed reorganization-depth
  limit.
- Genesis is mined with a RandomX key derived as double-SHA-256 of its
  canonical header with the 32-bit nonce set to zero. Later blocks initially
  use the genesis block hash as their RandomX key. At heights 2,112, 4,160,
  and every 2,048 blocks thereafter, change the key to the hash of the block
  64 heights before the transition, on the candidate chain.
- Block headers include an unsigned 64-bit Unix timestamp and a 32-bit nonce.
  A timestamp must be greater than the median of the previous 11 timestamps.
  Blocks more than two hours ahead of a node's clock are reconsidered later,
  not permanently invalidated. There is no minimum inter-block spacing.
- Canonical serialized blocks, including header, coinbase, transactions, and
  signatures, may be at most 100,000 bytes. Each non-genesis block references
  its immediate parent. One coinbase is required first; otherwise empty blocks
  are permitted.
- The transaction commitment is a Bitcoin-style Merkle root of transaction
  IDs: pair hashes with double-SHA-256, duplicating the final hash on an odd
  level. Reject duplicate transaction IDs in a block and mutated trees with
  duplicated branches.
- Coinbase data is limited to 80 bytes total, including the minimally encoded
  block height, miner extra nonce, and optional message. The height must match
  the block. The genesis headline is chosen after publication at launch; the
  headline establishes a not-before time, not proof against private mining.
  Coinbase may have multiple ordinary public-key payouts, or none.

## Ownership and transactions

- Ownership uses UTXOs and 64-byte BIP-340 Schnorr signatures over secp256k1.
  A transaction input references one prior output. No duplicate inputs or
  block-level double spends are allowed. A transaction may spend an earlier
  transaction in the same block.
- Only ordinary 32-byte x-only public-key payment outputs and fixed-format
  SHA-256 hashlocked swap outputs are allowed. There is no general scripting
  or arbitrary-data output. Consensus accepts any 32-byte key payload;
  wallets reject invalid BIP-340 public keys before sending.
- Transactions may have multiple inputs. An ordinary payment or swap lock
  has one payment/contract output followed by at most one optional change
  output. Positive amounts as small as one unit are valid. Key reuse is
  allowed. Apart from required signatures and swap secrets, inputs carry no
  arbitrary payload.
- A swap output commits to recipient and refund keys, a 32-byte SHA-256
  hashlock and a 64-bit absolute refund height. The lock's refund height must
  be later than its containing block. Before that height, the recipient may
  claim with a valid signature and exactly 32-byte preimage matching the
  hashlock; at and after that height, only the refund key may refund. Claims
  expose the secret publicly. The keys may be identical; no additional
  minimum delay is required.
- A claim or refund spends one contract per transaction and may also spend
  ordinary inputs to pay fees. The first output is a positive payout to the
  authorized contract key. Any optional second change output also goes to
  that key. The fee may be paid from the locked value. Claims and refunds may
  spend a lock created earlier in the same block.
- Coinbase outputs mature according to their creation height `h`:
  `min(4320, 100 * (1 + floor(h / 144)))` blocks. They first become spendable
  at height `h + maturity`. Both subsidy and fee payouts obey this rule.
- Each input's signature commits to the transaction's inputs and outputs,
  the particular input, the spent output amounts and conditions, and the
  network genesis identifier. Signatures are excluded from their own signing
  preimage. Only one signature mode is allowed. The proposed encoding and
  domain separation are described below.
- Transaction IDs are double-SHA-256 of complete canonical signed transaction
  bytes. A new transaction must not overwrite an existing transaction ID with
  unspent outputs. Version fields are required for blocks and transactions;
  unknown versions are invalid unless activated by a future upgrade.

## Addresses

User-facing addresses are Bech32m, containing the 32-byte x-only public key
without an address-version field. The mainnet human-readable prefix is `cik`;
the testnet prefix is `tcik`. Wallets reject wrong-network addresses and
invalid public keys. Addresses are a wallet convention, not a new output type.
Fixed-size keys, hashlocks, secrets, the signed retention field, and coinbase
messages can still carry arbitrary data; eliminating a general data field
does not make the chain incapable of storing arbitrary information.

## Proposed binary formats

These are **draft testnet proposals**, not finalized mainnet rules. Hashes
below are the raw 32 output bytes of the hash functions, not reversed for
display. Integers are unsigned little-endian. Variable counts use canonical
Bitcoin CompactSize encoding: a one-byte value below 253, or prefix `fd`, `fe`
or `ff` followed by a 16-, 32- or 64-bit little-endian value respectively,
using the shortest form. Unknown types, noncanonical counts, truncation,
trailing bytes and transactions exceeding 100,000 bytes are rejected.

The proposed **84-byte header** is:

| Field | Bytes |
|---|---:|
| Version (`1`) | 4 |
| Previous RandomX block hash | 32 |
| Transaction Merkle root | 32 |
| Unix timestamp | 8 |
| Compact target | 4 |
| Nonce | 4 |

The genesis RandomX key is double-SHA-256 of these 84 bytes with the nonce
set to zero. If any other field changes, including a Merkle root changed by a
coinbase extra nonce, the key must be recomputed.

The draft **coinbase** encoding is: version (`1`, 4 bytes), CompactSize data
length, data bytes, CompactSize output count, and that many canonical payment
outputs. The data begins with the minimally encoded block-height script push
(`OP_0`, `OP_1`–`OP_16`, or a minimal positive script number), followed by
optional miner bytes. The entire data is 1–80 bytes. A coinbase ID is the
double-SHA-256 of this encoding.

The draft **block envelope** is the 84-byte header, CompactSize transaction
count including the coinbase, CompactSize coinbase byte length, encoded
coinbase, then for each ordinary transaction a CompactSize byte length and its
encoded transaction. Lengths and prefixes count toward the 100,000-byte block
limit. The first 2,016-header retarget window includes genesis, and the first
adjustment is at height 2,016. If fewer than 11 ancestor timestamps exist,
the median is the sorted element at index `count/2`.

A proposed **non-coinbase transaction** is encoded in this order:

| Field | Encoding |
|---|---|
| Version | 4 bytes, value `1` |
| Requested retention | 8 bytes, seconds; zero means indefinite |
| Input count | CompactSize, positive |
| Each input | previous transaction ID (32), output index (4), spend mode (1), optional secret, signature (64) |
| Output count | CompactSize, one or two |
| Each output | value (16), type (1), recipient public key (32), optional contract fields |

Input modes are `0` for a payment spend, `1` for a claim, and `2` for a
refund. Only a claim includes a secret, exactly 32 bytes between its mode
and signature. Output type `0` is a payment with no extra fields. Type `1`
is a hashlocked contract with a 32-byte refund public key, 32-byte SHA-256
hashlock and 8-byte refund height following the recipient public key.
The second output, when present, must be a payment. Values are 16-byte
little-endian smallest-unit amounts; zero and values above the cap are invalid.
The transaction ID is double-SHA-256 of the entire encoding above, including
all signatures and secrets.

For input index `i`, the proposed signature message is:

```text
genesis_hash[32] || uint32_le(i) || unsigned_transaction || spent_outputs
```

`unsigned_transaction` is encoded exactly as above but omits every input's
64-byte signature. It still includes all modes and claim secrets.
`spent_outputs` concatenates the canonical output encoding of **every** input's
resolved UTXO, in input order. The signer and validator must obtain those
outputs from the intended chain, not trust unverified data. The 32-byte digest
signed with BIP-340 is
`SHA256(SHA256(tag) || SHA256(tag) || message)`, where the UTF-8 tag is
`Rock/txsig/v1`. Each input has one 64-byte signature; its index and the
network's actual genesis hash provide separation. Signature bytes are omitted
from the message, so signers may produce signatures in any order.

This transaction-ID scheme includes signatures, so a different valid
signature changes the ID. Participants must refer to the **confirmed** lock
transaction and output when negotiating a swap; fee replacement or a changed
signature can invalidate references to an unconfirmed transaction.

## Local node and mining policy

These policies do not change block validity:

- Senders choose fees, including zero; miners choose their minimum fee rate.
  The default relay minimum is one smallest unit per serialized byte. Miners
  may choose their own inclusion and ordering policies.
- The signed transaction contains a requested mempool retention duration in
  seconds. The default is 2,592,000 seconds (30 days); zero means indefinite.
  Nodes may configure storage limits, reject, or evict transactions sooner.
  Expiration is local policy and does not invalidate a transaction in a block.
- Nodes persist their mempool where possible, relay validated transactions,
  and periodically rebroadcast pending transactions. A rebroadcast does not
  extend a currently pending transaction's local expiration. Once expired or
  evicted, a later rebroadcast may be accepted as newly received. Nodes keep
  a bounded orphan pool for transactions whose parents are not yet known.
- Fee replacement applies only against a transaction currently in the local
  mempool. It retains all original inputs, payment/contract terms, recipient
  amount, and signed retention request; change may be adjusted. Added inputs
  must be confirmed and not conflict with unrelated pending transactions.
  The absolute fee must increase by at least 10% and one smallest unit, the fee
  rate must increase, and the new fee must cover the original and evicted
  descendants' total fees. Invalid descendants are removed. A claim/refund fee
  bump preserves its authorized payout and may add inputs rather than reduce
  that payout. The replacement retains the original local expiration.
- After a reorganization, re-evaluate disconnected transactions and restore
  still-valid ones if policy allows. Recheck maturity and swap deadlines;
  remove transactions that have become invalid. Pruned nodes validate from
  genesis before deleting old blocks and may need to download them again for
  a deep reorganization.

## Open implementation and launch details

The following are not yet specified and must be resolved before compatible
nodes can be implemented or the testnet reset:

- Review the proposed header, block, coinbase, non-coinbase transaction and
  signature byte layouts above against independent implementations and test
  vectors.
- The exact genesis header fields, zero-nonce key preimage and coinbase
  headline bytes; their final values and mainnet genesis hash remain unset.
  Specify how changing the genesis extra nonce affects key derivation and
  provide full genesis and RandomX key-transition vectors.
- Independent target, cumulative-work and chain-reorganization test vectors.
- Exact coinbase, block and transaction state-transition rules, including fee
  replacement recognition and rounding. The proposed signing algorithm,
  encoding and transaction validator require independent review.
- Independent verification of the draft testnet genesis: coinbase data is
  `00 || "Rock draft testnet 2026"`, timestamp 1797465600, compact target
  `0x1f418937`, nonce 143, and raw RandomX hash
  `9c6f6db919349f7c238330eac426ca56d3deca10fa620995690511b2c9290a00`.
  This testnet has a distinct genesis and identity.
- Networking, peer discovery, transaction relay, mining protocol, wallet
  recovery, crash safety, limits, and software upgrade activation. The current
  prototype does not implement these proposed mainnet rules.

These open items are not permission to silently choose conflicting consensus
rules. Confirm consequential choices and publish cross-implementation test
vectors before treating this document as a final specification.
