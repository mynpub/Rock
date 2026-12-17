# Rock

Rock is a deliberately small, experimental cryptocurrency testnet. It uses
RandomX proof of work and secp256k1 signatures. It is not audited, has no value,
and must not be used for real funds or presented as a production network.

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
