# CLI Reference (`gopq`)

Every command below is implemented in `cmd/` on top of the `lib/` packages —
the CLI is a thin, documented surface over the library. Build it with
`go build -o bin/gopq .` (see the [README](../README.md)); everywhere below you
can substitute `go run . <command> …`.

```
gopq
├── keys      gen | inspect        post-quantum key material (PEM)
├── kem       demo | hybrid        ML-KEM round trip; hybrid X25519MLKEM768 exchange
├── hpke      demo | suites        HPKE (RFC 9180) seal/open; X-Wing hybrid default
├── sig       demo | paramsets     ML-DSA sign/verify; parameter-set sizes
├── check     TARGET               probe any TLS server's key exchange group
├── tlsconfig                      print the quantum-safe TLS configuration guide
├── bench                          PQ vs classical throughput on this machine
├── rest      serve | call         PQ-capable REST API
├── grpc      serve | call         PQ-capable gRPC (+ ML-DSA request auth)
├── s2s       demo | serve | call  service-to-service PQ channel (pqchan)
└── version                        toolchain + PQC support summary
```

Conventions:

- `keys/` and `certs/` are gitignored — runtime secret material is never
  committed. Private keys are written `0600`, public files `0644`.
- `--insecure` skips certificate verification; it exists for self-signed local
  demos and must not be used against real infrastructure.
- Commands that serve (rest/grpc/s2s) shut down gracefully on SIGINT/SIGTERM.

## `gopq version`

Reports the CLI version, build metadata, the Go toolchain, and which
post-quantum primitives that toolchain provides. Release builds carry the
git tag they were built from; untagged development builds report `dev`:

```
$ gopq version
gopq 0.1.0
commit 1a2b3c4, built 2026-12-06T12:00:00Z
go go1.27.5 (darwin/arm64)

Post-quantum support in this Go toolchain:
  crypto/mlkem  ML-KEM-768/1024 (FIPS 203)     ✓ stdlib
  crypto/mldsa  ML-DSA-44/65/87 (FIPS 204)     ✓ stdlib (Go 1.27+)
  crypto/tls    X25519MLKEM768 hybrid group    ✓ automatic (Go 1.24+)
  crypto/tls    MLKEM1024 standalone group     ✓ (Go 1.27+)
  crypto/hpke   HPKE (RFC 9180)                ✓ stdlib
```

## `gopq keys` — post-quantum key material

| Subcommand | Flags (defaults) | Purpose |
|---|---|---|
| `gen` | `--dir keys` `--name service` `--kem 768\|1024` `--sig 44\|65\|87` `--if-missing` | Write `<name>.kem.{key,pub}` (ML-KEM) and `<name>.sig.{key,pub}` (ML-DSA) |
| `inspect` | `FILE…` | Identify a PEM: type, sizes, fingerprint |

`gen` creates the directory (`0700`) if needed. With `--if-missing` it skips
generation when both private keys already exist (handy for containers and
first-boot scripts).

```
$ gopq keys gen --dir keys --name demo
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

These are the same identity formats used by `gopq s2s` and importable by any
program through [`lib/mlkemx`](Library-Guide.md) and
[`lib/pqsig`](Library-Guide.md). `inspect` recognizes all four PEM types plus
anything unrecognized, and prints fingerprints in the SSH-style
`sha256:aa:bb:…` format.

## `gopq kem` — key encapsulation

`gopq kem demo [--set 768|1024]` walks the three FIPS 203 steps (KeyGen →
Encaps → Decaps):

```
$ gopq kem demo --set 768
ML-KEM demo — parameter set ML-KEM-768 (FIPS 203)

1. KeyGen
   encapsulation key (public):   1184 bytes  bac18d25194bd6b5395877bda4487ce6...
   decapsulation key (secret):   64-byte seed (not shown)

2. Encapsulate (sender side)
   ciphertext:                   1088 bytes  29f56ad05c40b519eeea7fabcddd6187...
   shared secret:                32 bytes  cfc2682bf5f9b7e7bc470762c7f71d45...

3. Decapsulate (receiver side)
   recovered shared secret:      32 bytes  cfc2682bf5f9b7e7bc470762c7f71d45...

✓ shared secrets match — a symmetric key (e.g. AES-256-GCM) can now
  be derived from this secret via HKDF and used to protect traffic.

Sizes: public=1184  ciphertext=1088  shared=32
```

`gopq kem hybrid` runs an educational construction inspired by TLS's
X25519MLKEM768 ([`lib/hybrid`](Library-Guide.md)): the initiator posts X25519
+ ML-KEM-768 public keys, the responder encapsulates and replies with an
ephemeral X25519 key share + ciphertext, and both sides derive the same
64-byte hybrid secret (`X25519 secret || ML-KEM secret`) — then expand it to
direction-separated AES-256-GCM channel keys via HKDF. The byte order differs
from RFC 10024's TLS group; use `crypto/tls` for interoperable TLS. It ends by
reminding you that in real TLS 1.3 a differently ordered secret feeds the TLS
key schedule, and that
`GODEBUG=tlsmlkem=0` disables the hybrid group.

## `gopq hpke` — hybrid public key encryption

`gopq hpke demo [--suite …]` runs a full HPKE round trip
([`lib/hpke`](Library-Guide.md)): recipient KeyGen, sender Seal
(encapsulate + encrypt in one call), receiver Open, then a stateful session
with a sequence-numbered AEAD record and an exporter check on both sides:

```
$ gopq hpke demo
HPKE demo — suite MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM
KEM: MLKEM768-X25519 (X-Wing hybrid) (post-quantum)

1. KeyGen (recipient)
   encapsulation key (public):   1216 bytes  a57cb4c3063c53b5c81f221829440af5...

2. Seal (sender side)
   sealed blob (enc||ciphertext): 1174 bytes  40d62976157193224670b480e3e48e54...

3. Open (receiver side)
   recovered plaintext:          "meet me at the post-quantum checkpoint"

✓ one-shot round trip works; the info binding ("gopq-hpke-demo/v1")
  must match on both sides, like pqsig's signing contexts.

4. Stateful session (sequence-numbered AEAD records)
   encapsulated key (enc):       1120 bytes  cacf464bf536b27dc76e2f0ee98bbeb1...
   record one:                   "session record one"
   exporter (32 bytes):          efd11d2a26108f0fa2003e1865f2a1ce...  ✓ both sides agree
```

`--suite` selects the cipher suite (default `xwing`): `xwing`
(MLKEM768-X25519 hybrid, the default), `mlkem768`, `mlkem1024`,
`mlkem768-p256`, `mlkem1024-p384`, or `x25519` (classical baseline, for
benchmarking only). `gopq hpke suites` prints the preset table with PQ
status. Unlike a raw KEM (`gopq kem demo`), HPKE standardizes the whole
pipeline — KEM, HKDF key derivation, sequence-numbered AEAD nonces, AAD
binding, and exporter mode — so independent implementations interoperate
byte-for-byte (verified against the RFC 9180 and draft-ietf-hpke-pq test
vectors). Note the PQ KEM identifiers come from draft-ietf-hpke-pq, a draft
rather than a final RFC.

## `gopq sig` — post-quantum signatures

`gopq sig demo [--set 44|65|87] [--message …] [--context …]` signs, verifies,
then proves the signature rejects a tampered message **and** a wrong signing
context (ML-DSA context binding, via `mldsa.Options.Context`):

```
3. Verify
   ✓ signature valid
   ✓ tampered message rejected
   ✓ signature bound to its context (wrong context rejected)
Sizes: public=1952 signature=3309 (compare: Ed25519 public=32 signature=64)
```

Defaults: `--set 65`, `--message` a built-in sample, `--context
pq-demo/context`. The demo closes with the practical note that lattice
signatures are bigger than classical ones — the current trade-off for quantum
resistance, which matters for constrained links but not for service-to-service
RPCs.

`gopq sig paramsets` prints the FIPS 204 table:

```
$ gopq sig paramsets
SET          PUBLIC     SIGNATURE  NIST LEVEL     NOTES
-----------  ---------- ---------- -------------- -----
ML-DSA-44    1312       2420       1              smallest/faster; level 1
ML-DSA-65    1952       3309       3              recommended default; level 3
ML-DSA-87    2592       4627       5              highest security; level 5
```

## `gopq check` — probe any TLS server

```
gopq check TARGET [--ca-file CA.pem | --insecure] [--classical] [--require-pq] [--timeout 8s] [--json]
```

`TARGET` is a URL (`https://host[:port]`), `host`, or `host:port` (default
443; `http://` URLs default to 80). It dials with Go's **PQ-capable
defaults** and reports what was negotiated; `--classical` dials a second time
with an explicitly classical `CurvePreferences` list to demonstrate the
fallback story; `--require-pq` exits 2 when no PQ group was negotiated
(CI-friendly); `--json` prints the machine-readable result.
`--ca-file` verifies the server chain against a PEM CA file in place of the
system roots; it cannot be combined with `--insecure`. Output distinguishes
the negotiated key exchange group, leaf certificate signature and public-key
algorithm, and whether the certificate chain was verified. A PQ group says
nothing by itself about the certificate signature.

**Exit codes:** `0` = connected, `1` = connection error, `2` = connected but
`--require-pq` was not satisfied.

```
$ gopq check cloudflare.com
cloudflare.com:443
  TLS version:       TLS 1.3
  Cipher suite:      TLS_AES_128_GCM_SHA256
  Key exchange:      X25519MLKEM768 (0x11ec, 4588) ✓
  Construction:      hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)
  Post-quantum:      true
  Cert fingerprint:  sha256:…
  Leaf signature:    ECDSA-SHA256
  Leaf public key:   ECDSA
  Cert verified:     true
  Handshake:         52 ms
  → verified peer identity and PQ key exchange protect this TLS connection
```

When the result is *not* post-quantum, the output tells you why and what to
do: TLS 1.3 with a classical group means a client or server disabled the PQ
groups (server-side fix: leave `CurvePreferences` unset — see
[`gopq tlsconfig`](#gopq-tlsconfig)); pre-TLS 1.3 means hybrid groups simply
don't apply (they are TLS 1.3 mechanisms).

## `gopq tlsconfig`

Prints the full configuration guide: the golden rule, correct/strict/wrong
configs, the Go-version timeline, kill switches (`GODEBUG=tlsmlkem=0`,
`GODEBUG=tlssecpmlkem=0`), and the known group-ID table. The guide is
documented in full on the [Why Post-Quantum?](Why-Post-Quantum.md) page.

## `gopq bench` — what does PQ cost?

`[--quick] [--iters N]` (default `--iters 2000`; `--quick` divides the base
count by 4). Single-threaded ops/sec for ML-KEM (keygen/encaps/decaps), ML-DSA
(sign/verify), X25519, Ed25519, RSA-2048, plus an end-to-end **TLS 1.3
handshake over loopback with X25519MLKEM768 verified per iteration** (Apple
Silicon numbers, `--quick`):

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

Read it this way: a PQ-capable TLS handshake costs **sub-millisecond** here;
the ML-KEM keygen you pay is on the *client* side per connection, while
servers only encapsulate (cheap). The bench verifies the negotiated group on
every TLS iteration and fails loudly if the hybrid group is not actually used.

## `gopq rest` — PQ-capable REST API

| Subcommand | Flags (defaults) |
|---|---|
| `serve` | `--addr :8443` `--cert-dir certs` `--strict-tls13` `--no-sign` |
| `call` | `--url https://localhost:8443/pqinfo` `--insecure` `--message MSG` (POSTs to `/echo`) |

`serve` bootstraps a self-signed certificate (`server.crt`/`server.key`, 90-day
validity, SANs for `localhost`/`127.0.0.1`/`::1`) and an ML-DSA-65 identity
(`rest-identity.sig.key`, created on first use) into `--cert-dir`, then serves
[`lib/restapi`](Library-Guide.md): `/`, `/pqinfo`, `/echo` (ML-DSA-signed),
`/healthz`, `/.well-known/pq-policy`. Every response carries `X-PQ-Group`,
`X-PQ-Post-Quantum`, `X-PQ-Cipher-Suite` headers and per-request server logs of
the negotiated group. `--strict-tls13` requires TLS 1.3 and rejects a
classical negotiated group; `--no-sign` disables response signing.

```
$ gopq rest call --url https://localhost:8443/pqinfo --insecure
— connection to localhost:8443 —
  negotiated group:   X25519MLKEM768 (0x11ec (4588))
  post-quantum:       true
  cipher suite:       TLS_AES_128_GCM_SHA256
```

`--message` round-trips through `/echo`, verifies the server's **ML-DSA
signature** against the key it presents, and prints the verification result:

```
✓ ML-DSA signature verified (ML-DSA-65 (FIPS 204))
  signing key fingerprint: sha256:7f:ed:d3:20:…:8e:cc
```

(The demo response carries the signing key for convenience; in production you
pin or distribute server identities out-of-band — see
[Security Notes](Security-Notes.md).)

## `gopq grpc` — PQ-capable gRPC

| Subcommand | Flags (defaults) |
|---|---|
| `serve` | `--addr :9443` `--cert-dir certs` `--auth` `--trusted-keys DIR` `--trust-any` |
| `call` | `--addr localhost:9443` `--name Ada` `--stream` `--auth` `--cert-dir certs` |

Two available PQ protections (see [`lib/grpcpq`](Library-Guide.md) and the
[gRPC Request Auth](gRPC-Request-Auth.md) spec):

1. **Transport**: gRPC over TLS 1.3 — grpc-go uses `crypto/tls` under the
   hood, so `X25519MLKEM768` is offered by default. Per-RPC interceptors
   extract the negotiated group from the connection state and return it inside
   every reply.
2. **Application auth (`--auth`)**: callers sign `timestamp‖nonce‖method` with
   an ML-DSA identity and send it in `x-pq-*` metadata; servers verify against
   an allowlist (`--trusted-keys`, a directory of `*.pub` PEMs) or, in loud
   demo mode, `--trust-any`. `--auth` requires one of the two. Clock-skew and
   replay (nonce) checks included. The client keeps its identity in
   `grpc-client.sig.key` under `--cert-dir` (generated on first use) and trusts
   the demo server cert found there, falling back to the system pool.

```
$ gopq grpc call --addr localhost:9443 --name Ada
reply: Hello, Ada!
  key exchange:  X25519MLKEM768 (0x11ec) ✓
  cipher suite:  TLS_AES_128_GCM_SHA256
  TLS version:   TLS 1.3
  post-quantum:  true
```

```
$ # server running with --auth --trust-any; a client without --auth is rejected:
error: rpc error: code = Unknown desc = grpcpq: missing x-pq-signature metadata (client not using ML-DSA auth?)
```

> **grpc-go gotcha:** on grpc-go v1.85 the *deprecated*
> `grpc.UnaryInterceptor` / `grpc.StreamInterceptor` server options stall unary
> RPCs (headers sent, request body never dispatched → `DeadlineExceeded`) when
> hand-composed chains are involved. This repo uses the modern
> `grpc.ChainUnaryInterceptor` / `grpc.ChainStreamInterceptor` /
> `grpc.WithChain*Interceptor` APIs exclusively. If you ever see "HEADERS but
> no DATA", check for deprecated interceptor options first.

## `gopq s2s` — service-to-service post-quantum channels

| Subcommand | Flags (defaults) |
|---|---|
| `demo` | — (both endpoints in one process, zero setup) |
| `serve` | `--addr :7443` `--name service` `--keys-dir keys` `--trust-mode tofu\|keys` |
| `call` | `--addr localhost:7443` + same identity/trust flags + `--message "hello quantum"` `--count 3` |

`demo` is the fastest way to see the whole protocol work — fresh in-memory
identities, mutual explicit trust, full handshake, and task/result exchanges,
with both endpoints' transcripts printed:

```
=== client handshake ===
pqchan handshake (client side)
  protocol:        v1
  key exchange:    hybrid X25519 ECDH + ML-KEM-768 (FIPS 203)
  identity:        ML-DSA-65, context "go-post-quantum/pqchan/v1/hello"
  transcript:      SHA-256 e173e665e564d5fb04462064b9e95158c64cf327c896355c32b424c036b1e3d8
  channel keys:    AES-256-GCM (HKDF-SHA256, direction-separated)
  peer identity:   sha256:d4:af:72:…:09:8e:ea:37
  handshake size:  12902 bytes on wire

✓ transcript hashes match: e173e665…1e3d8
  "processed: invoice-42" → "processed: invoice-42" (by warehouse-demo)
  …
```

`serve`/`call` run the same channel **across processes** with on-disk ML-DSA
identities (generated on first use) and two trust modes:

| `--trust-mode` | Peer keys come from | Pin file |
|---|---|---|
| `tofu` (default) | pinned on first use, SSH-style | `keys/tofu-<name>.json` |
| `keys` | explicit allowlist | glob `keys/*.peer.pub` |

`keys` mode fails at startup if no `*.peer.pub` file matches. The peer public
keys must be provisioned before the process starts; see the pod to pod
example in [Kubernetes and Helm](Kubernetes-Helm.md).

Identity files follow `keys/<name>.sig.key` (private, `0600`) and
`keys/<name>.sig.pub` (public). Resetting a peer's identity while keeping the
other side's pin (or allowlist) correctly rejects the connection. The full
wire protocol is specified on the [pqchan Protocol](PQChan-Protocol.md) page.
