<p align="center">
  <img src="assets/go-post-quantum-logo.png" alt="go-post-quantum — post-quantum cryptography for Go services" width="520">
</p>

# go-post-quantum

[![CI](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/ci.yml)
[![Security](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/security.yml/badge.svg)](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/security.yml)

**The one-stop toolkit for preparing Go services for the post-quantum era.**

A `gopq` cobra CLI, an importable `lib/` package suite, and three runnable service patterns —
**REST**, **gRPC**, and **service-to-service channels** — secured with NIST-standardized
post-quantum cryptography built **purely on the Go standard library**:

| Primitive | Standard | Where it's used here |
|---|---|---|
| **ML-KEM-768/1024** (Kyber) | FIPS 203, `crypto/mlkem` | TLS hybrid key exchange; `pqchan` key establishment |
| **ML-DSA-44/65/87** (Dilithium) | FIPS 204, `crypto/mldsa` | Response signing, gRPC request auth, `pqchan` mutual auth |
| **X25519MLKEM768** | IANA group `0x11ec`, `crypto/tls` | Quantum-safe TLS, negotiated automatically (Go 1.24+) |
| **AES-256-GCM + HKDF-SHA256** | RFC 5116 / RFC 5869 | `pqchan` record protection, channel-key derivation |

No cgo. No third-party crypto. One static binary.

---

## Contents

- [Why post-quantum, and why now](#why-post-quantum-and-why-now)
- [Requirements](#requirements)
- [Building](#building)
- [60-second tour](#60-second-tour)
- [CLI catalog (`gopq`)](#cli-catalog-gopq)
- [Building your own services](#building-your-own-services)
- [Library guide (`lib/`)](#library-guide-lib)
- [Local Docker examples](#local-docker-examples)
- [Optional liboqs path](#optional-liboqs-path)
- [Security notes & caveats](#security-notes--caveats)
- [Repository layout & development](#repository-layout--development)
- [Contributing and security](#contributing-and-security)
- [References](#references)

---

## Why post-quantum, and why now

Two threats make "we'll fix it when quantum computers arrive" a bad plan:

1. **Shor's algorithm** breaks every classical key-exchange and signature scheme in use
   today (RSA, Diffie-Hellman, ECDH/X25519, ECDSA, Ed25519) on a sufficiently large
   quantum computer.
2. **Harvest-now, decrypt-later**: traffic encrypted *today* with classical key exchange
   can be recorded and decrypted *later*. Anything with a long confidentiality horizon
   (credentials, health records, source code, service meshes) is already exposed.

NIST finalized the replacements in 2024: **ML-KEM** (FIPS 203, formerly Kyber) for key
encapsulation and **ML-DSA** (FIPS 204, formerly Dilithium) for signatures. The
conservative, standards-track deployment pattern is the **hybrid**: run the post-quantum
mechanism *together with* a classical one so the connection stays secure even if either
component is later broken. That is exactly what TLS 1.3's `X25519MLKEM768` group is.

### Post-quantum support in Go, version by version

| Go | What landed |
|---|---|
| **1.23** | Experimental `X25519Kyber768Draft00` hybrid curve (`0x6399`) — the era of Gil Adda's article *[Post Quantum Cryptography Web Server in Go 1.23](https://medium.com/cyberark-blog/post-quantum-cryptography-web-server-in-go-1-23-6b95a97b7b5d)* and the [hub-adda/golang-pqc-examples](https://github.com/hub-adda/golang-pqc-examples) repo |
| **1.24** | Finalized `X25519MLKEM768` (`0x11ec`), **enabled by default** for TLS 1.3; `crypto/mlkem` (FIPS 203) |
| **1.27** | `crypto/mldsa` (FIPS 204 signatures); **public `tls.ConnectionState.CurveID`** — the article's reflection hack (`testingOnlyCurveID`) is obsolete; standalone `MLKEM1024` group |

> **The golden rule of quantum-safe Go TLS: never set `tls.Config.CurvePreferences`.**
> When it's `nil`, Go's default group list includes the post-quantum hybrid. An explicit
> list of classical curves silently disables post-quantum key exchange. `gopq tlsconfig`
> prints the full guide; `gopq check --classical` demonstrates the failure mode live.

---

## Requirements

| Tool | Version | Notes |
|---|---|---|
| Go | **1.27.4+** | `go.mod` pins `go 1.27.4`; `GOTOOLCHAIN=auto` fetches newer/older toolchains automatically |
| git | recent | used only to clone and contribute; the build has no Git version requirement |
| Docker | any recent | optional — only for container packaging |
| protoc + plugins | optional | only to regenerate `gen/greeter/v1` from `proto/` |

---

## Building

```sh
git clone https://github.com/andrew-ships-stuff/go-post-quantum
cd go-post-quantum

go build -o bin/gopq .      # the CLI
./bin/gopq version            # sanity check

go test ./...               # library test suite
go vet ./... && gofmt -l .  # hygiene (both should be clean/empty)
```

Run without building: `go run . <command> …` everywhere below.

Regenerate gRPC stubs after editing `proto/` (requires plugins on `PATH`):

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
PATH="$(go env GOPATH)/bin:$PATH" protoc --proto_path=proto \
  --go_out=. --go_opt=module=github.com/andrew-ships-stuff/go-post-quantum \
  --go-grpc_out=. --go-grpc_opt=module=github.com/andrew-ships-stuff/go-post-quantum \
  proto/greeter/v1/greeter.proto
```

---

## 60-second tour

```sh
# 1. What does this toolchain give me?
./bin/gopq version

# 2. Generate post-quantum key material (ML-KEM + ML-DSA, PEM files)
./bin/gopq keys gen --dir keys --name demo

# 3. Watch a full post-quantum handshake inside one process
./bin/gopq s2s demo

# 4. Serve a quantum-safe REST API and inspect the negotiated group
./bin/gopq rest serve --addr :8443 &
./bin/gopq check localhost:8443 --insecure
./bin/gopq rest call --url https://localhost:8443/pqinfo --insecure

# 5. Serve quantum-safe gRPC and call it
./bin/gopq grpc serve --addr :9443 &
./bin/gopq grpc call --addr localhost:9443 --name Ada

# 6. Probe the real world: is *this* site post-quantum?
./bin/gopq check cloudflare.com

# 7. What does post-quantum cost on this machine?
./bin/gopq bench --quick
```

---

## CLI catalog (`gopq`)

Every command below is implemented in `cmd/` on top of the `lib/` packages — the CLI is
a thin, documented surface over the library.

```
gopq
├── keys      gen | inspect        post-quantum key material (PEM)
├── kem       demo | hybrid        ML-KEM round trip; hybrid X25519MLKEM768 exchange
├── sig       demo | paramsets     ML-DSA sign/verify; parameter-set sizes
├── check     TARGET               probe any TLS server's key exchange group
├── tlsconfig                      print the quantum-safe TLS configuration guide
├── bench                          PQ vs classical throughput on this machine
├── rest      serve | call         quantum-safe REST API
├── grpc      serve | call         quantum-safe gRPC (+ ML-DSA request auth)
├── s2s       demo | serve | call  service-to-service PQ channel (pqchan)
└── version                        toolchain + PQC support summary
```

### `gopq version`

```
gopq 0.1.0
go go1.27.4 (darwin/arm64)

Post-quantum support in this Go toolchain:
  crypto/mlkem  ML-KEM-768/1024 (FIPS 203)     ✓ stdlib
  crypto/mldsa  ML-DSA-44/65/87 (FIPS 204)     ✓ stdlib (Go 1.27+)
  crypto/tls    X25519MLKEM768 hybrid group    ✓ automatic (Go 1.24+)
  crypto/tls    MLKEM1024 standalone group     ✓ (Go 1.27+)
  crypto/hpke   HPKE (RFC 9180)                ✓ stdlib
```

### `gopq keys` — post-quantum key material

| Subcommand | Flags | Purpose |
|---|---|---|
| `gen` | `--dir keys` `--name service` `--kem 768\|1024` `--sig 44\|65\|87` `--if-missing` | Write `<name>.kem.{key,pub}` (ML-KEM) and `<name>.sig.{key,pub}` (ML-DSA) |
| `inspect` | `FILE…` | Identify a PEM: type, sizes, fingerprint |

```
$ ./bin/gopq keys gen --dir keys --name demo
Generated demo key material in keys:

  KEM  (key encapsulation)  ML-KEM-768
    private: keys/demo.kem.key  (secret, 64-byte seed)
    public:  keys/demo.kem.pub  (1184 bytes)
  SIG  (digital signature)  ML-DSA-65
    private: keys/demo.sig.key  (secret, 32-byte seed)
    public:  keys/demo.sig.pub  (1952 bytes)
    fingerprint: sha256:76:f1:c9:12:…:b2:63

Treat *.key files like passwords. Share only *.pub files.
```

`keys/` and `certs/` are gitignored — runtime secret material is never committed.

### `gopq kem` — key encapsulation

`gopq kem demo [--set 768|1024]` walks the three FIPS 203 steps (KeyGen → Encaps → Decaps):

```
2. Encapsulate (sender side)
   ciphertext:                   1088 bytes  17fc84e7b98ca551efe3fd7c8bdfa5bc…
   shared secret:                32 bytes  a994a637b74cbf2194e1fb86c27fb46d…
3. Decapsulate (receiver side)
   recovered shared secret:      32 bytes  a994a637b74cbf2194e1fb86c27fb46d…
✓ shared secrets match — a symmetric key (e.g. AES-256-GCM) can now
  be derived from this secret via HKDF and used to protect traffic.
Sizes: public=1184  ciphertext=1088  shared=32
```

`gopq kem hybrid` runs the **exact construction TLS uses for X25519MLKEM768**
(`lib/hybrid`): the initiator posts X25519 + ML-KEM-768 public keys, the responder
encapsulates and replies with an ephemeral X25519 key share + ciphertext, and both sides
derive the same 64-byte hybrid secret (`X25519 secret || ML-KEM secret`) — then expand it
to direction-separated AES-256-GCM channel keys via HKDF.

### `gopq sig` — post-quantum signatures

`gopq sig demo [--set 44|65|87] [--message …] [--context …]` signs, verifies, then proves
the signature rejects a tampered message **and** a wrong signing context (ML-DSA context
binding, via `mldsa.Options.Context`):

```
3. Verify
   ✓ signature valid
   ✓ tampered message rejected
   ✓ signature bound to its context (wrong context rejected)
Sizes: public=1952 signature=3309 (compare: Ed25519 public=32 signature=64)
```

`gopq sig paramsets` prints the FIPS 204 table (44/65/87 → sizes, NIST levels).

### `gopq check` — probe any TLS server

```
gopq check TARGET [--insecure] [--classical] [--require-pq] [--timeout 8s] [--json]
```

`TARGET` is a URL (`https://host[:port]`), `host`, or `host:port` (default 443). It dials
with Go's **quantum-safe defaults** and reports what was negotiated; `--classical` dials a
second time with an explicitly classical `CurvePreferences` list to demonstrate the
fallback story; `--require-pq` exits 2 when no PQ group was negotiated (CI-friendly).

```
$ ./bin/gopq check cloudflare.com
cloudflare.com:443
  TLS version:       TLS 1.3
  Cipher suite:      TLS_AES_128_GCM_SHA256
  Key exchange:      X25519MLKEM768 (0x11ec, 4588) ✓
  Construction:      hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)
  Post-quantum:      true
  Handshake:         52 ms
  → this connection is secure against 'harvest now, decrypt later' attacks
```

### `gopq tlsconfig`

Prints the full configuration guide: the golden rule, correct/strict/wrong configs, the
Go-version timeline, kill switches (`GODEBUG=tlsmlkem=0`, `GODEBUG=tlssecpmlkem=0`), and
the known group-ID table (including the historical `0x6399` draft curve).

### `gopq bench` — what does PQ cost?

`[--quick] [--iters N]`. Single-threaded ops/sec for ML-KEM (keygen/encaps/decaps),
ML-DSA (sign/verify), X25519, Ed25519, RSA-2048, plus an end-to-end **TLS 1.3 handshake
over loopback with X25519MLKEM768 verified per iteration** (apple silicon, `--quick`):

```
ALGORITHM      OPERATION                   OPS/SEC       PER-OP   ITERATIONS
ML-KEM-768     keygen                        21583         46µs          500
ML-KEM-768     encaps                        44152         23µs         2000
ML-KEM-768     decaps                        32448         31µs         2000
ML-DSA-65      sign                           4581        218µs          500
ML-DSA-65      verify                        13258         75µs         2000
X25519         keygen+DH                     15942         63µs         2000
Ed25519        sign                          88701         11µs         2000
RSA-2048       sign                           1574        635µs          251
TLS1.3+PQ      handshake (loopback)           2585        387µs          126
```

Read it this way: a PQ-capable TLS handshake costs **sub-millisecond** here; the ML-KEM
keygen you pay is on the *client* side per connection, while servers only encapsulate
(cheap).

### `gopq rest` — quantum-safe REST API

| Subcommand | Flags |
|---|---|
| `serve` | `--addr :8443` `--cert-dir certs` `--strict-tls13` `--no-sign` |
| `call` | `--url https://localhost:8443/pqinfo` `--insecure` `--message MSG` (POSTs to `/echo`) |

`serve` bootstraps a self-signed cert and an ML-DSA-65 identity into `--cert-dir`, then
serves `lib/restapi`: `/`, `/pqinfo`, `/echo` (ML-DSA-signed), `/healthz`,
`/.well-known/pq-policy`. Every response carries `X-PQ-Group`, `X-PQ-Post-Quantum`,
`X-PQ-Cipher-Suite` headers and per-request server logs of the negotiated group.

```
$ ./bin/gopq rest call --url https://localhost:8443/pqinfo --insecure
— connection to localhost:8443 —
  negotiated group:   X25519MLKEM768 (0x11ec (4588))
  post-quantum:       true
  cipher suite:       TLS_AES_128_GCM_SHA256
```

`--message` round-trips through `/echo`, verifies the server's **ML-DSA signature**
against the key it presents, and prints the verification result:

```
✓ ML-DSA signature verified (ML-DSA-65 (FIPS 204))
  signing key fingerprint: sha256:7f:ed:d3:20:…:8e:cc
```

### `gopq grpc` — quantum-safe gRPC

| Subcommand | Flags |
|---|---|
| `serve` | `--addr :9443` `--cert-dir certs` `--auth` `--trusted-keys DIR` `--trust-any` |
| `call` | `--addr localhost:9443` `--name Ada` `--stream` `--auth` `--cert-dir certs` |

Two independent PQ protections (see `lib/grpcpq`):

1. **Transport**: gRPC over TLS 1.3 — grpc-go uses `crypto/tls` under the hood, so
   `X25519MLKEM768` is negotiated automatically. Per-RPC interceptors extract the
   negotiated group from the connection state and return it inside every reply.
2. **Application auth (`--auth`)**: callers sign `timestamp‖nonce‖method` with an
   ML-DSA identity and send it in `x-pq-*` metadata; servers verify against an allowlist
   (`--trusted-keys`, a directory of `*.pub` PEMs) or, in loud demo mode, `--trust-any`.
   Clock-skew and replay (nonce) checks included.

```
$ ./bin/gopq grpc call --addr localhost:9443 --name Ada
reply: Hello, Ada! This greeting crossed a post-quantum secured channel.
  key exchange:  X25519MLKEM768 (0x11ec) ✓
  cipher suite:  TLS_AES_128_GCM_SHA256
  TLS version:   TLS 1.3
  post-quantum:  true
```

```
$ # server running with --auth --trust-any; a client without --auth is rejected:
error: rpc error: code = Unknown desc = grpcpq: missing x-pq-signature metadata (client not using ML-DSA auth?)
```

> **grpc-go gotcha discovered the hard way (see PLAN.md §6.11):** on grpc-go v1.85 the
> *deprecated* `grpc.UnaryInterceptor` / `grpc.StreamInterceptor` server options stall
> unary RPCs (headers sent, request body never dispatched → `DeadlineExceeded`) when
> hand-composed chains are involved. This repo uses the modern
> `grpc.ChainUnaryInterceptor` / `grpc.ChainStreamInterceptor` /
> `grpc.WithChain*Interceptor` APIs exclusively. If you ever see "HEADERS but no DATA",
> check for deprecated interceptor options first.

### `gopq s2s` — service-to-service post-quantum channels

| Subcommand | Flags |
|---|---|
| `demo` | — (both endpoints in one process, zero setup) |
| `serve` | `--addr :7443` `--name service` `--keys-dir keys` `--trust-mode tofu\|keys` |
| `call` | `--addr localhost:7443` + same identity/trust flags + `--message` `--count N` |

`demo` is the fastest way to see the whole protocol work:

```
=== client handshake ===
pqchan handshake (client side)
  protocol:        v1
  key exchange:    hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)
  identity:        ML-DSA-65, context "go-post-quantum/pqchan/v1/hello"
  transcript:      SHA-256 09c6e7c2d8b4ea92…78cb39
  channel keys:    AES-256-GCM (HKDF-SHA256, direction-separated)
  peer identity:   sha256:b2:a9:ed:79:…:44:0c
  handshake size:  12902 bytes on wire

✓ transcript hashes match: 09c6e7c2d8b4ea92…78cb39
  "processed: invoice-42" → "processed: invoice-42" (by warehouse-demo)
  …
```

`serve`/`call` run the same channel **across processes** with on-disk ML-DSA identities
(generated on first use) and either TOFU pinning (`--trust-mode tofu`, SSH-style pin file)
or an explicit allowlist (`--trust-mode keys`).

---

## Building your own services

The CLI is a demo surface; **the product is the `lib/` packages**. Three patterns:

### 1. REST API — quantum-safe TLS + PQ-signed responses

```go
import (
    "github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
    "github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

certFile, keyFile, _, _ := tlsq.EnsureCertFiles("certs",
    []string{"localhost"}, []string{"127.0.0.1"}, 90*24*time.Hour)
cert, _ := tlsq.LoadCert(certFile, keyFile)

srv, _ := restapi.NewServer(restapi.Options{
    Addr:     ":8443",
    Cert:     cert,          // TLS 1.3 clients get X25519MLKEM768 automatically
    Identity: kp,            // *pqsig.KeyPair → ML-DSA-signed /echo (optional)
})
log.Fatal(srv.ListenAndServe())
```

### 2. gRPC service — PQ transport + ML-DSA request authentication

```go
import (
    "github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
    "google.golang.org/grpc"
)

creds, _ := grpcpq.ServerTransportSecurity(cert)
srv := grpc.NewServer(
    grpc.Creds(creds),
    grpc.ChainUnaryInterceptor(          // modern API — see gotcha above
        grpcpq.PQInfoUnaryInterceptor(), // records negotiated group per RPC
        grpcpq.MLDSAAuthUnaryInterceptor(grpcpq.AuthOptions{
            Trusted: trustedKeys,        // []pqsig.PublicKey allowlist
        }),
    ),
    grpc.ChainStreamInterceptor(grpcpq.PQInfoStreamInterceptor()),
)
grpcpq.RegisterGreeter(srv, grpcpq.NewGreeterServer(logger))
```

Clients attach identity with `grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(kp))`,
and read the negotiated group server-side via `grpcpq.PQInfoFromContext(ctx)`.

### 3. Service-to-service — the `pqchan` channel

```go
import "github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"

conn, err := pqchan.Dial(ctx, "warehouse:7443", pqchan.Options{
    Identity: clientKeyPair,                 // ML-DSA-65 identity
    Trust:    pqchan.TrustFromFiles("keys/warehouse.sig.pub"), // or TrustTOFU(path)
})
conn.Send(Task{ID: 1, Payload: "invoice-42"})
var result Result
conn.Recv(&result)
fmt.Print(conn.Info().String())  // full handshake transcript for logs
```

### What is post-quantum where?

| Layer | Mechanism | PQ? |
|---|---|---|
| TLS key exchange | X25519MLKEM768 hybrid (auto-negotiated) | ✓ hybrid |
| TLS record protection | AES-GCM / ChaCha20-Poly1305 | ✓ (symmetric KEM-resistant) |
| TLS certificate signature | ECDSA P-256 | ✗ classical — X.509 has no ML-DSA certs yet |
| REST response signatures | ML-DSA-65 | ✓ |
| gRPC request auth | ML-DSA-65 signatures in metadata | ✓ |
| `pqchan` handshake | ML-KEM-768 + X25519 + ML-DSA mutual auth | ✓ |
| `pqchan` records | AES-256-GCM, sequence-bound | ✓ |

---

## Library guide (`lib/`)

Import any package directly:
`github.com/andrew-ships-stuff/go-post-quantum/lib/<pkg>`.

| Package | What it gives you |
|---|---|
| **`lib/tlsq`** | Quantum-safe `tls.Config` builders (`ServerConfig`, `StrictServerConfig`, `ClientConfig` — CurvePreferences *never* set), connection inspection (`Inspect`, `InspectHTTP`, group naming incl. the historical `0x6399`), self-signed cert bootstrap (`SelfSigned`, `EnsureCertFiles`), fingerprints |
| **`lib/mlkemx`** | Ergonomic ML-KEM (FIPS 203): parameter sets, key generation, encaps/decaps, PEM serialization, sizes |
| **`lib/pqsig`** | Ergonomic ML-DSA (FIPS 204): sets, key pairs from seeds, context-bound sign/verify, PEM, fingerprints |
| **`lib/hybrid`** | The X25519MLKEM768 construction as an explicit, inspectable API (Initiator/Responder/KeyShare + HKDF channel keys) — for understanding or building custom protocols |
| **`lib/pqchan`** | The service-to-service PQ channel: mutual ML-DSA auth, hybrid ML-KEM+X25519 handshake, HKDF key schedule, AES-GCM records with sequence binding, explicit/TOFU trust, `Conn.Send/Recv` JSON messaging |
| **`lib/restapi`** | Ready REST scaffold: PQ headers + logging, `/pqinfo`, ML-DSA-signed `/echo`, `/.well-known/pq-policy`, signature verification helper |
| **`lib/grpcpq`** | gRPC building blocks: PQ TLS creds, per-RPC PQ-info interceptors, ML-DSA request-auth interceptors (server+client), replay/skew protection, reference `Greeter` service |
| **`lib/aws/awsx`** | Local-only AWS SDK v2 config with fake credentials, endpoint guard, and TLS transport reporting |
| **`lib/aws/{s3,kms,secretsmanager,dynamodb}`** | Small service wrappers used by the standalone Floci examples |
| **`lib/oqsx`** | Optional cgo/liboqs KEM helpers under the `liboqs` build tag |

Quick taste:

```go
package main

import (
    "bytes"
    "errors"
    "log"

    "github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
    "github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func main() {
    if err := demo(); err != nil { log.Fatal(err) }
}

func demo() error {
    kemKey, err := mlkemx.Generate(mlkemx.Set768)
    if err != nil { return err }
    shared, ciphertext := kemKey.Public().Encapsulate()
    recovered, err := kemKey.Decapsulate(ciphertext)
    if err != nil { return err }
    if !bytes.Equal(shared, recovered) { return errors.New("KEM mismatch") }

    signingKey, err := pqsig.Generate(pqsig.DefaultSet())
    if err != nil { return err }
    message := []byte("hello")
    signature, err := signingKey.Sign(message, "my-protocol/v1")
    if err != nil { return err }
    return signingKey.Public().Verify(message, signature, "my-protocol/v1")
}
```

---

## Local Docker examples

The Compose examples bind exposed ports to `127.0.0.1` and use Docker volumes for
certificates, keys, and MySQL data. They require no cloud account or real AWS credentials.
`make docker-setup` builds the Go image, pulls nginx/MySQL/Floci, and checks the
nginx/MySQL OpenSSL versions in their containers. It is the recommended first command:

```sh
make docker-setup
make docker-test       # REST, gRPC, orders -> warehouse
make nginx-test        # hybrid TLS at nginx and verified HTTPS upstream
make peer-test         # two mutually authenticated client peers
make mysql-test        # Go -> MySQL 26.10, strict PQ KEX and certificate validation
make mysql-inventory   # read-only PQC settings and live session report
make mysql-sign-test   # MySQL CLI -> MySQL with ML-DSA-65 certificates
make aws-test          # S3, KMS, Secrets Manager, DynamoDB against Floci
make docker-down
make aws-down
```

| Topology | Local service | Mechanism | Verification |
|---|---|---|---|
| client/server | Go REST and gRPC | TLS 1.3 hybrid KEX | `make docker-test` prints `X25519MLKEM768` |
| client/server | nginx -> REST | TLS 1.3 hybrid KEX at nginx; HTTPS upstream | `docker compose -f deploy/docker-compose.yml --profile nginx up -d nginx`; `go run . check localhost:10443 --insecure --require-pq` |
| client/server | Go -> MySQL 26.10 | TLS 1.3 hybrid KEX, validated local certificate | `make mysql-test` checks both Go TLS state and MySQL session status |
| client/server | MySQL CLI -> MySQL 26.10 | hybrid KEX plus ML-DSA-65 handshake certificate | `make mysql-sign-test` reports `mldsa65` |
| server/server | orders -> warehouse | `pqchan` hybrid KEX, ML-DSA mutual identity, AES-GCM records | `make docker-test` prints transcript and responses |
| client/client | peer-a <-> peer-b | same `pqchan` protocol on both peers | `make peer-test` prints handshake and acknowledgement |
| local AWS SDK | Go -> Floci | functional AWS API emulation over **HTTP**, no PQ TLS | `make aws-test` reports `HTTP: no TLS or PQ transport` |

`nginx:stable-alpine` was checked with `nginx -V` and reports OpenSSL 3.5.9.
Its configuration leaves the TLS group list at the OpenSSL default; `gopq check`
confirmed `X25519MLKEM768` at the proxy. The REST upstream uses HTTPS and
nginx verifies its pinned local certificate. The client should trust the nginx
certificate rather than use `--insecure` outside this local demo.

`mysql:innovation` was checked as MySQL 26.10.0 with OpenSSL 3.5.9. Its
`force_pqc=ON` configuration requires PQ key exchange. The Go client loads a
locally generated certificate, verifies the `mysql` DNS name, and fails if its
TLS state or MySQL's fresh-session status lacks an ML-KEM group. The separate
signed-server stage uses OpenSSL 3.5 to generate an ML-DSA CA, server and client
certificates and uses the MySQL CLI with `--force-pqc --use-pqc-sign`. Go's
`crypto/x509` does not yet validate ML-DSA certificates, so that stage uses the
MySQL CLI. The two MySQL demos use different ports (`3307` and `3308`).
`make mysql-inventory` creates a metadata-only audit account for the local
container, then reports server controls, TLS library, main listener policy,
the current session's KEX/signature, and replication-channel count.

The AWS examples are intentionally local. `lib/aws/awsx.Config` accepts only
loopback and the Compose emulator hostnames and injects fake credentials.
`lib/aws/{s3,kms,secretsmanager,dynamodb}` wrap AWS SDK v2 operations; their
standalone `examples/aws/<service>` programs can be run with
`AWS_ENDPOINT_URL=http://127.0.0.1:4566 go run ./examples/aws/s3` (and the
other three directory names). Floci's HTTP endpoint cannot demonstrate PQ TLS.
KMS envelope encryption uses AES-GCM locally, and Secrets Manager stores an
ML-DSA key, but those features do not change the transport posture.

The first run creates TOFU pins in a Docker volume. Resetting just one peer's
identity while keeping the other's pin will correctly reject the connection.
For a clean demo reset, use `docker compose -f deploy/docker-compose.yml down -v`
which deletes local demo certificates, keys, and databases.

---

## Optional liboqs path

The default module build uses Go's standard library. `lib/oqsx` and the
`examples/liboqs/kemtcp` binaries are behind the `liboqs` build tag and need
the C liboqs library. `make docker-liboqs` builds a container with liboqs 0.16.0
and liboqs-go 0.16.0. The TCP KEM example is intentionally **unauthenticated**;
it demonstrates encapsulation and decapsulation, not a secure channel. Use
`pqchan` or TLS for authenticated application traffic.

---

## Security notes & caveats

- **Hybrids are deliberate.** Pure post-quantum key exchange is standardized but young;
  the hybrid keeps classical security if ML-KEM ever breaks, and post-quantum security if
  X25519 ever breaks. This project uses ML-DSA for application identity where stated.
- **Certificates stay classical** (ECDSA P-256 here). Go's `crypto/x509` cannot carry
  ML-DSA certificates yet; session quantum-safety comes from the key exchange, not the
  cert signature. Fully PQ PKI today requires non-stdlib stacks (e.g. OQS OpenSSL builds).
- **`pqchan` is educational-grade by design.** It is a faithful, test-covered protocol
  (see `lib/pqchan` tests: handshake, replay, tamper, trust rejection), but production
  service-to-service security should still prefer mTLS/PQ-TLS or a service mesh. Use
  `pqchan` where you need PQ *service identity* now, on stock Go.
- **TOFU and `--trust-any` inherit SSH's first-use weaknesses.** Prefer explicit key
  allowlists (`--trusted-keys`, `TrustFromFiles`) outside demos.
- **Kill switches exist for debugging:** `GODEBUG=tlsmlkem=0` (disable hybrid),
  `GODEBUG=tlssecpmlkem=0` (disable NIST-curve hybrids).
- **Secret hygiene:** everything generated at runtime (`keys/`, `certs/`, `*.pem`,
  `*.key`) is gitignored; private PEMs are written `0600`.

---

## Repository layout & development

```
cmd/            cobra CLI (thin layer over lib/)
examples/       standalone Go, MySQL, AWS, peer, and liboqs programs
deploy/         Dockerfiles, Compose files, nginx and MySQL configuration
lib/            the importable product (see Library guide)
gen/            protoc-generated gRPC stubs (committed)
proto/          .proto sources (proto/greeter/v1/greeter.proto)
assets/         repo logo (used above)
```

Development loop:

```sh
go build ./... && go vet ./... && go test ./... && gofmt -l .
```

Maintainers also keep a living handoff document (`PLAN.md` — design decisions, empirically
verified stdlib API facts, and hard-won gotchas such as the grpc-go deprecated-interceptor
stall documented in the gRPC section above) **out of the public repository**; it is
gitignored by design.

---

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands, and pull request
guidance, and [AGENTS.md](AGENTS.md) for coding-agent instructions. Changes to
`master` go through pull requests with required CI checks. The CI workflow tests
Go on Linux, macOS, and Windows and runs the local Docker topologies. The
security workflow runs CodeQL, govulncheck, gosec, and PR dependency review;
Dependabot tracks Go modules, Actions, and Docker base images.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

---

## References

- Gil Adda, *[Post Quantum Cryptography Web Server in Go 1.23](https://medium.com/cyberark-blog/post-quantum-cryptography-web-server-in-go-1-23-6b95a97b7b5d)* — CyberArk Engineering; and the companion repo [hub-adda/golang-pqc-examples](https://github.com/hub-adda/golang-pqc-examples)
- NIST **FIPS 203** (ML-KEM) and **FIPS 204** (ML-DSA)
- Cloudflare Research, *[Post-Quantum Cryptography for All](https://blog.cloudflare.com/post-quantum-encryption-for-all/)*
- [open-quantum-safe/liboqs-go](https://github.com/open-quantum-safe/liboqs-go) — Go bindings to liboqs for algorithms beyond NIST (Falcon, SPHINCS+, Frodo, SIKE); optional tagged integration built by `make docker-liboqs`
- [Floci](https://github.com/floci-io/floci) — local AWS API emulator used by the SDK examples
- [MySQL post-quantum cryptography release notes](https://dev.mysql.com/doc/relnotes/mysql/26.10/en/news-26-7-0.html) — TLS KEX and signature controls
- [NGINX post-quantum cryptography guide](https://blog.nginx.org/blog/pqc-nginx) — OpenSSL 3.5 group defaults
- IANA TLS Parameters registry (group IDs `0x11eb`–`0x11ee`, historical `0x6399`)
- Go proposal & docs: `crypto/tls` hybrid key exchange (`GODEBUG=tlsmlkem`), `crypto/mlkem`, `crypto/mldsa`

## License

[MIT](LICENSE) © 2026 Andrew Lien
