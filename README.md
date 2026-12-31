handshake-node
==============

[![Build Status](https://github.com/blinklabs-io/handshake-node/actions/workflows/go-test.yml/badge.svg)](https://github.com/blinklabs-io/handshake-node/actions/workflows/go-test.yml)
[![ISC License](https://img.shields.io/badge/license-ISC-blue.svg)](http://copyfree.org)
[![GoDoc](https://img.shields.io/badge/godoc-reference-blue.svg)](https://pkg.go.dev/github.com/blinklabs-io/handshake-node)

handshake-node is a Handshake (HNS) blockchain full node written in Go. It is a
fork of [btcd](https://github.com/btcsuite/btcd), but its target behavior is the
Handshake network: Handshake block headers, proof-of-work, transactions,
covenants, name state, P2P transport, mining, and RPCs.

This is not a Bitcoin node, and it does not include a wallet. Wallet software
must manage keys, signing, coin selection, and wallet state externally.

## Current Status

The current release is 0.6.0 for Handshake mainnet. It includes:

- Handshake mainnet and regtest chain parameters.
- Blake2b/SHA3 Handshake proof-of-work and 236-byte block headers.
- Handshake transaction outputs with address and covenant data.
- Name covenant validation, Urkel-backed name state, and name proof RPCs.
- Brontide P2P transport with authenticated inbound negotiation. Discovered
  outbound peers remain plaintext because address gossip is not a trusted
  identity-key source.
- Mempool, mining, `getblocktemplate`, coinbase proof handling, and a Stratum
  v1 MVP server.
- Authenticated JSON-RPC, websocket notifications, unsigned covenant
  constructors, `hnsctl`, and `rpcclient` support. Websocket clients that are
  slow, unauthenticated, or stalled are bounded and disconnected.
- An optional [UTxO RPC](https://utxorpc.org) v1beta server (Connect, gRPC and
  gRPC-Web), disabled unless a listen address is configured.
- hsd-compatible claim and airdrop proof relay, submission RPCs, and expanded
  operational RPC coverage.
- Handshake bloom filtering and partial Merkle proofs compatible with hsd.
- Bounded mempool, peer queue, signature cache, and per-IP peer admission
  memory with operator-facing runtime metrics.
- Configuration-free mainnet container startup, cgroup-aware CPU sizing, and
  multi-platform release artifacts.
- A resumable hsd parity runner and pinned interoperability/recovery tests for
  mainnet-readiness validation.
- Full-block Handshake P2P service suitable for cdnsd indexing.
- Initial block download that gates fast validation on proven checkpoints,
  expires requests to silent peers, and, once the chain is current, retries
  them from other peers.
- SOCKS5 proxy and Tor support, including onion peers and stream isolation.

## Requirements

[Go](https://go.dev/doc/install) 1.27.5 or newer. The modules declare
`go 1.27.5`, so an older Go (1.21 or later) downloads that toolchain
automatically unless `GOTOOLCHAIN=local` is set.

## Build

```bash
git clone https://github.com/blinklabs-io/handshake-node.git
cd handshake-node
make build
```

To install the node and command-line tools into your Go binary directory:

```bash
go install -v . ./cmd/...
```

## Run

```bash
handshake-node
```

The daemon can start with no configuration. The JSON-RPC server stays disabled
until credentials are set with `--rpcuser`/`--rpcpass` or
`--rpclimituser`/`--rpclimitpass`:

```bash
handshake-node \
  --rpcuser=myuser \
  --rpcpass=mypassword \
  --rpclisten=127.0.0.1:12037
```

Environment variables use the `HANDSHAKE_NODE_` prefix, for example
`HANDSHAKE_NODE_RPCUSER` and `HANDSHAKE_NODE_RPCPASS`.

## Ports

| Port  | Purpose |
|-------|---------|
| 12038 | Mainnet P2P |
| 12037 | Mainnet RPC |
| 12039 | Prometheus metrics, disabled by default |
| 12040 | Stratum, disabled by default |
| 12041 | UTxO RPC, disabled by default |

JSON-RPC is authenticated and TLS-enabled by default. The UTxO RPC endpoint is
not authenticated, so a non-loopback bind needs `--utxorpcallowpublic`. Do not
expose RPC, UTxO RPC, metrics, or Stratum listeners publicly without reviewing
the security options in `docs/configuration.md` and `docs/utxo_rpc.md`.

## Test

```bash
make unit
make lint
```

Integration tests run serially because the daemon harness allocates local
ports:

```bash
go test -p 1 -v -tags=rpctest ./integration/...
```

Live protocol tests need an hsd v8.0.0 checkout at the pinned commit with its
locked dependencies installed:

```bash
git clone https://github.com/handshake-org/hsd.git /tmp/hsd-v8
git -C /tmp/hsd-v8 switch --detach 9f013c1cb7f92edf94db69fbd69daf34adf655fb
npm ci --prefix /tmp/hsd-v8
HSD_DIR=/tmp/hsd-v8 make hsd-interop
```

See [docs/readiness/mainnet.md](docs/readiness/mainnet.md) for what the gate
covers.

## Documentation

- [Configuration](docs/configuration.md)
- [Controlling the node with hnsctl](docs/controlling.md)
- [JSON-RPC API](docs/json_rpc_api.md)
- [UTxO RPC](docs/utxo_rpc.md)
- [Mining](docs/mining.md)
- [Tor](docs/configuring_tor.md)
- [Wallet integration](docs/wallet.md)
- [cdnsd integration](docs/cdnsd.md)
- [Docker](docs/using_docker.md)

## License

handshake-node is licensed under the [copyfree](http://copyfree.org) ISC
License. Upstream btcd-derived code is also ISC licensed.
