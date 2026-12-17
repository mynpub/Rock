# Rock

Rock is a deliberately small, experimental cryptocurrency testnet. It uses
RandomX proof of work and secp256k1 signatures. It is not audited, has no value,
and must not be used for real funds or presented as a production network.

The owner's proposed future mainnet rules are recorded separately in
[`CONSENSUS.md`](CONSENSUS.md). They are **not implemented** by this v2 node.

A separate, incomplete draft-consensus testnet node can be built with
`go build -o rock-draft ./cmd/rock-testnet` using the RandomX build flags
below. It validates and synchronizes its own chain and can mine empty blocks,
but **cannot yet submit payments or swaps**. It listens only on loopback and
must not be used for real assets. Run `./rock-draft -help` for its options.

## Build

Install Go 1.23+, a C/C++ compiler, CMake, and the official
[RandomX](https://github.com/tevador/RandomX) library (v1.2.1 or newer). For
example, install RandomX into `/usr/local` with:

```sh
git clone --depth 1 --branch v1.2.1 https://github.com/tevador/RandomX.git
cd RandomX
mkdir build && cd build
cmake -DARCH=native -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local ..
make -j2
sudo make install
sudo ldconfig
cd ../..
CGO_CFLAGS="-I/usr/local/include" CGO_LDFLAGS="-L/usr/local/lib" go build -o rock .
CGO_CFLAGS="-I/usr/local/include" CGO_LDFLAGS="-L/usr/local/lib" go test ./...
```

The node uses RandomX's light mode, which requires about 256 MiB of memory. Each
block is worth 50 ROCK units, the reward does not halve, and proof of work
requires a hash whose first hexadecimal digit is zero. These intentionally
easy, fixed settings are only for experimentation. The testnet uses a constant
RandomX seed and does not implement production-grade difficulty adjustment,
key rotation, or fork-choice rules.

## Run two nodes

Generate a wallet for the miner:

```sh
./rock keygen --out miner.json
```

The wallet file contains an unencrypted private key; keep it private and backed
up. Testnet ROCK has no value.

Start a mining node, using the printed address:

```sh
./rock node --listen 127.0.0.1:8080 --miner ADDRESS --data node1.json
```

Start a second node and connect it to the first:

```sh
./rock node --listen 127.0.0.1:8081 --peers http://127.0.0.1:8080 --data node2.json
```

Create a second wallet and send whole ROCK units to its printed address:

```sh
./rock keygen --out recipient.json
./rock send --key miner.json --to RECIPIENT_ADDRESS --amount 1 --node http://127.0.0.1:8080
```

Nodes synchronize chains by polling configured peers. Transactions must be
submitted to a node that is mining. The node exposes read-only `GET /status`
and `GET /chain`, and `POST /transactions` for signed transfers. Do not expose
these unauthenticated testnet endpoints to untrusted networks.

## Atomic-swap test contracts

This version resets the testnet to v2. Old chain files and v1 nodes are
incompatible; use new chain files on every node. The fixed, very easy proof of
work makes this network insecure. **Do not swap against valuable assets.**

Rock supports transfers and one contract type only: a SHA-256 hashlock with an
absolute Rock block-height deadline. Locking debits the sender. Before the
deadline, only the recipient can claim with a 32-byte preimage; starting at the
deadline, only the sender can refund. Both actions require the owner's signature
and consume the contract. Contract fields and the revealed preimage are public.
There is no general scripting or arbitrary-data field. Transaction fields have
fixed meanings and lengths; unknown fields are rejected on submission. Keys,
addresses, signatures, nonces, and hash preimages can nevertheless encode data.

To experiment, use two wallets on a fresh v2 node and fund the sender. The
initiator generates a secret locally and shares only its printed hash with the
counterparty:

```sh
umask 077
./rock secret > secret.txt
./rock lock --key miner.json --to RECIPIENT_ADDRESS --amount 1 \
  --hash PRINTED_SHA256_HASH --expiry REFUND_HEIGHT
```

`--expiry` is an absolute **Rock** block height, greater than the height of the
block containing the lock. Save the printed contract ID. The lock must be mined
and confirmed; CLI acceptance only means it entered the node's memory pool.
Inspect `/chain` to check the lock, its ID's signed fields, and confirmations.
The recipient can then claim before expiry:

```sh
./rock claim --key recipient.json --contract CONTRACT_ID < secret.txt
```

Alternatively, if unclaimed, the sender may refund once the next block height
is at least the expiry:

```sh
./rock refund --key miner.json --contract CONTRACT_ID
```

The contract ID is the lowercase SHA-256 digest of the UTF-8 bytes of the
compact JSON signing payload, in this exact field order, with no trailing
newline (substitute the lock's values):

```json
{"network":"rock-testnet-genesis-v2","type":"lock","from":"SENDER_ADDRESS","to":"RECIPIENT_ADDRESS","amount":1,"nonce":1,"hashlock":"SHA256_HASH","expiry":100}
```

The sender's nonce and expiry are unsigned decimal integers; the amount is a
positive integer. The public key and signature are not part of this ID.
The signature is a compact, compressed secp256k1 signature of this digest.
Independently verify the signature, lock fields, ID, and sufficient
confirmations before relying on a contract.

For a cross-chain swap the parties must negotiate and independently inspect a
compatible SHA-256 contract on the other chain using the **same 32-byte
preimage**. Typically the secret owner locks Rock with a longer deadline, waits
for the other party's shorter-lived contract to confirm, and claims that
contract; the other party learns the revealed preimage from that chain and
claims Rock. Allow a substantial safety margin for both chains' block rates,
confirmations, reorganizations, and network delays. The CLI does not create,
inspect, or monitor the other chain; this is a manual protocol, not an automated
swap. Never reveal the secret until the counterparty's correct contract is
confirmed. Submitting a claim reveals it immediately to the node, even before
confirmation. Pending transactions are not persistent or relayed, and the CLI
expects earlier transactions from the same sender to confirm before another is
submitted. Node responses are not independently validated by the CLI.
