# Library Guide (`lib/`)

The CLI is a demo surface; the `lib/` packages are importable building blocks.
Import any package directly:

```
github.com/andrew-ships-stuff/go-post-quantum/lib/<pkg>
```

| Package | What it gives you |
|---|---|
| **`lib/tlsq`** | Quantum-safe `tls.Config` builders (`ServerConfig`, `StrictServerConfig`, `ClientConfig` — CurvePreferences *never* set), connection inspection (`Inspect`, `InspectHTTP`, group naming incl. the historical `0x6399`), self-signed cert bootstrap (`SelfSigned`, `EnsureCertFiles`), fingerprints |
| **`lib/mlkemx`** | Ergonomic ML-KEM (FIPS 203): parameter sets, key generation, encaps/decaps, PEM serialization, sizes |
| **`lib/pqsig`** | Ergonomic ML-DSA (FIPS 204): sets, key pairs from seeds, context-bound sign/verify, PEM, fingerprints |
| **`lib/hybrid`** | Inspectable X25519 + ML-KEM exchange with custom byte order (Initiator/Responder/KeyShare + HKDF channel keys) — for understanding or building custom protocols; not TLS wire compatible |
| **`lib/hpke`** | Hybrid Public Key Encryption (RFC 9180 + draft-ietf-hpke-pq) over the stdlib `crypto/hpke`: named suite presets (X-Wing default), PEM keys, one-shot Seal/Open + stateful sessions, exporters, RFC/draft KATs |
| **`lib/pqchan`** | The service-to-service PQ channel: mutual ML-DSA auth, hybrid ML-KEM+X25519 handshake, HKDF key schedule, AES-GCM records with sequence binding, explicit/TOFU trust, `Conn.Send/Recv` JSON messaging |
| **`lib/restapi`** | Ready REST scaffold: PQ headers + logging, `/pqinfo`, ML-DSA-signed `/echo`, `/.well-known/pq-policy`, signature verification helper |
| **`lib/grpcpq`** | gRPC building blocks: PQ TLS creds, per-RPC PQ-info interceptors, ML-DSA request-auth interceptors (server+client), replay/skew protection, reference `Greeter` service |
| **`lib/aws/awsx`** | Local-only AWS SDK v2 config with fake credentials, endpoint guard, and TLS transport reporting |
| **`lib/aws/{s3,kms,secretsmanager,dynamodb,eventing}`** | Small service wrappers used by the standalone Floci examples |
| **`lib/gcp/gcs`** | Official Cloud Storage SDK client restricted to a local HTTP emulator, with a bucket and object round trip |
| **`lib/azure/blob`** | Official Azure Blob SDK client restricted to local Azurite, with a container and blob round trip |
| **`lib/oqsx`** | Optional cgo/liboqs KEM helpers under the `liboqs` build tag |

Every core package also ships runnable examples (`example_test.go`): they are
executed and output-checked by `go test`, and pkg.go.dev renders them on each
package page, so the documented usage cannot drift from the code.

## Quick taste: KEM + signature in ten lines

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

## `lib/tlsq` — quantum-safe TLS configuration and inspection

The rules live on the [Why Post-Quantum?](Why-Post-Quantum.md) page; this
package is how you apply them.

| API | Notes |
|---|---|
| `ServerConfig(cert)` | `MinVersion` TLS 1.2, `CurvePreferences` deliberately unset |
| `StrictServerConfig(cert)` | Requires TLS 1.3 and rejects classical negotiated groups |
| `ClientConfig(serverName, rootCAs, insecure)` | Client config on Go defaults; `insecure` is demo-only |
| `Inspect(cs *tls.ConnectionState)` | `Connection` summary: version, cipher suite, group (name/ID/construction/`PostQuantum`), SNI, ALPN, peer cert fingerprint |
| `InspectHTTP(r *http.Request)` | Same, from a served/handled request's `r.TLS` |
| `GroupInfo(id)` / `IsPostQuantumGroup(id)` | Group naming incl. `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`, and the historical draft `0x6399` |
| `SelfSigned(hostnames, ips, validity)` | ECDSA P-256 self-signed cert (see [Security Notes](Security-Notes.md) for why the cert stays classical) |
| `EnsureCertFiles(dir, hostnames, ips, validity)` | Zero-config bootstrap: `dir/server.crt` + `dir/server.key`, generated only when missing; the CLI uses 90-day validity |
| `LoadCert`, `LoadCertPool` | PEM loaders for servers and clients that must trust private CAs |
| `FingerprintSHA256(data)` | `sha256:aa:bb:…` fingerprints, same format as pinning tooling |
| `VersionName(v)`, `Notice()` | Human-readable helpers used in CLI banners |

## `lib/mlkemx` — ML-KEM (FIPS 203) made ergonomic

Wraps `crypto/mlkem` with sets, PEM I/O, and sizes.

```go
kp, err := mlkemx.Generate(mlkemx.Set768)      // or Set1024
shared, ct := kp.Public().Encapsulate()        // sender side
recovered, err := kp.Decapsulate(ct)           // receiver side

// Persistence (PEM types "ML-KEM-768 Private Key" / "... Public Key"):
privPEM, _ := kp.MarshalPrivatePEM()           // 64-byte "d || z" seed
pubPEM, _ := kp.MarshalPublicPEM()
kp2, err := mlkemx.LoadPrivatePEM(privPEM)     // reconstruct from seed
pub, err := mlkemx.LoadPublicPEM(pubPEM)
```

- `ParseSet` accepts `"768"`, `"ml-kem-768"`, `"ML-KEM-1024"`, and the legacy
  draft names `"kyber768"`/`"kyber1024"`.
- Sizes (per set): 768 → public 1184, ciphertext 1088; 1024 → public 1568,
  ciphertext 1568; secret seed 64; shared key 32 — for both sets.
- **Implicit rejection:** per FIPS 203, a wrong-length-but-invalid ciphertext
  does not error; it yields a *wrong* shared key. Always verify derived keys by
  use (e.g. authenticated encryption) rather than assuming decapsulation
  success means validity.

## `lib/pqsig` — ML-DSA (FIPS 204) made ergonomic

Wraps `crypto/mldsa` with sets, seed-based keys, context-bound signing, PEM
I/O, and fingerprints.

```go
kp, err := pqsig.Generate(pqsig.DefaultSet())          // DefaultSet = ML-DSA-65
sig, err := kp.Sign(message, "my-protocol/v1")         // context-bound
err = kp.Public().Verify(message, sig, "my-protocol/v1")

// Persistence (PEM types "ML-DSA-65 Private Key" / "... Public Key"):
privPEM, _ := kp.MarshalPrivatePEM()              // 32-byte seed
kp2, err := pqsig.LoadPrivatePEM(privPEM)         // reconstruct from PEM
set65, _ := pqsig.ParseSet("65")
kp3, err := pqsig.NewKeyPairFromSeed(set65, seed32) // or from a raw 32-byte seed
signer := kp.Signer()                             // crypto.Signer for x509/JWT libs
```

- `ParseSet` accepts `"44"`, `"mldsa65"`, `"ml-dsa-65"`, `"ML-DSA-87"`, and
  the legacy names `dilithium2`/`dilithium3`/`dilithium5` (44↔D2, 65↔D3,
  87↔D5). Empty string maps to the default (65).
- Sizes: 44 → public 1312, signature 2420; 65 → 1952/3309; 87 → 2592/4627.
  Private keys are 32-byte seeds.
- **Context binding:** every `Sign`/`Verify` takes a context string (passed to
  `mldsa.Options.Context`). Use a distinct, protocol-specific context to
  prevent signature mix-and-match across protocols — `pqchan`, the REST `/echo`
  endpoint, and gRPC auth each bind their own context strings.
- `Fingerprint(data)` and `RandomNonce(n)` are exported helpers used by the
  auth protocols.

## `lib/hybrid` — inspectable X25519 + ML-KEM key exchange

An educational hybrid using the same two primitives as TLS 1.3, with every
byte visible. Its X25519-first serialization and shared-secret order differ
from RFC 10024's X25519MLKEM768 group; use `crypto/tls` for interoperable TLS.
Wire sizes: X25519 public 32, ML-KEM-768 public 1184, ciphertext
1088, key share 1120 (32 + 1088), combined secret 64 (`X25519 || ML-KEM`).

```go
initiator, _ := hybrid.NewInitiator()        // TLS client role
pk := initiator.Public()                     // X25519 + ML-KEM-768 keys to post

share, serverSecret, _ := hybrid.NewResponder().Handle(pk)  // ephemeral X25519 + encapsulate
clientSecret, _ := initiator.Finish(share)  // 64 bytes; equals serverSecret

c2s, s2c, _ := hybrid.DeriveChannelKeys(clientSecret, "my-protocol/v1")
// → two direction-separated AES-256-GCM AEADs via HKDF-SHA256
```

`ParseKeyShare` deserializes this package's 1120-byte responder key share. In
real TLS 1.3 a differently ordered secret feeds the TLS key schedule; the
helper exists for application-level protocols built on a hybrid secret
(`lib/pqchan` uses the same idea with its own key schedule).

## `lib/hpke` — HPKE (RFC 9180) made ergonomic

Hybrid Public Key Encryption standardizes what `lib/pqchan` hand-rolls for
its channel: KEM encapsulation + HKDF key derivation + sequence-numbered
AEAD records + an exporter, as one interoperable pipeline. The default suite
is **X-Wing** (`MLKEM768-X25519`, from draft-ietf-hpke-pq) — the same
"secure if either component is" hybrid posture as `lib/hybrid`, with pure
ML-KEM and classical X25519 presets alongside for benchmarking.
HPKE base mode encrypts to the recipient but does not authenticate the
sender. Authenticate the sender separately if the application requires it;
the `info` binding alone does not establish sender identity.

```go
kp, _ := hpke.GenerateKey(hpke.Default)          // X-Wing key pair
blob, _ := hpke.Seal(hpke.Default, kp.Public(), info, plaintext)  // enc || ciphertext
pt, _ := hpke.Open(hpke.Default, kp.Private(), info, blob)        // info must match
```

For sessions, `NewSender`/`NewRecipient` keep the encapsulated key separate
from per-record ciphertexts (sequence counters advance per record; a failed
Open does not), and `Export` derives shared application secrets. Suite
selection follows the `mlkemx.ParseSet` / `pqsig.ParseSet` convention:
`hpke.ParseSuite("xwing")`, `"mlkem768"`, `"768"`, `"x25519"`, … Keys
marshal to PEM like the other libs (`MarshalPEM`/`LoadPublicPEM`). The
package is verified against the vendored RFC 9180 and draft-ietf-hpke-pq
test vectors (see `lib/hpke/testdata/PROVENANCE.md`); the PQ KEM IDs come
from a draft, so treat the wire format as version-sensitive until
draft-ietf-hpke-pq advances.

## `lib/pqchan` — the service-to-service PQ channel

Mutually authenticated, encrypted, integrity-protected channels over TCP with
zero infrastructure. The wire protocol is fully specified on the
[PQChan Protocol](PQChan-Protocol.md) page; this section is the API surface.

```go
import "github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"

// Server side:
serverTrust, err := pqchan.TrustFromGlob("keys/*.peer.pub")
if err != nil { return err }
l, _ := pqchan.Listen(":7443", pqchan.Options{
    Identity: serverKeyPair, // *pqsig.KeyPair (ML-DSA)
    Trust:    serverTrust,
})
for {
    conn, err := l.Accept()   // performs the pqchan handshake
    go handle(conn)
}

// Client side:
clientTrust, err := pqchan.TrustFromFiles("keys/warehouse.sig.pub")
if err != nil { return err }
conn, err := pqchan.Dial(ctx, "warehouse:7443", pqchan.Options{
    Identity: clientKeyPair,
    Trust:    clientTrust,
})
conn.Send(Task{ID: 1, Payload: "invoice-42"})   // JSON, one authenticated record
var result Result
conn.Recv(&result)
fmt.Print(conn.Info().String())  // full handshake transcript for logs
```

- `Options`: `Identity` (required), `Trust` (required), `MaxMessageSize`
  (default 65,519 bytes), `HandshakeTimeout` (default 10s), `Logger`.
- Entry points: `Listen`/`Listener.Accept`, `Dial`, plus `Server(conn, opts)`
  and `Client(ctx, conn, opts)` for upgrading connections you already own.
- `Conn`: `Send(any)`/`Recv(any)` (JSON records), `Info()` (handshake
  transcript), `RemoteIdentity()`, `RemoteAddr()`/`LocalAddr()`, `Close()`
  (sends a close-notify record).
- Trust constructors: `TrustKeys(pubs...)`, `TrustFromFiles(paths...)`, `TrustFromGlob(pattern)`
  (explicit allowlist — recommended), `TrustTOFU(path)` (SSH-style pinning,
  JSON pin file written atomically, one peer per file). Helpers: `LoadIdentity`,
  `LoadOrCreateIdentity`, `SaveKeyPair`, `IsPrivateKeyPEM`, `DefaultLogger`.

## `lib/restapi` — ready REST scaffold

```go
cert, _ := tlsq.LoadCert(certFile, keyFile)
srv, _ := restapi.NewServer(restapi.Options{
    Addr:     ":8443",
    Cert:     cert,          // TLS 1.3 clients can negotiate X25519MLKEM768
    Identity: kp,            // *pqsig.KeyPair → ML-DSA-signed /echo (optional)
    // StrictTLS13: true,   // require a negotiated PQ group or fail
    // Logger: ..., ReadHeaderTimeout: 5 * time.Second,
})
log.Fatal(srv.ListenAndServe())
```

| Endpoint | Behavior |
|---|---|
| `GET /` | Plain-text summary of the negotiated group |
| `GET /pqinfo` | JSON: `tlsq.Connection` summary + server identity (algorithm, fingerprint, public-key PEM) |
| `POST /echo` | JSON `{"message": …}` echoed back, **ML-DSA-signed** (`nonce‖message`, context `go-post-quantum/restapi/echo/v1`); response carries signature, algorithm, fingerprint, public key; body limit 1 MiB |
| `GET /healthz` | `ok` |
| `GET /.well-known/pq-policy` | Machine-readable PQ posture statement |

Every response carries `X-PQ-Group`, `X-PQ-Group-ID`, `X-PQ-Post-Quantum`,
`X-PQ-Cipher-Suite` headers, and each request is logged with its negotiated
group. `restapi.VerifyEchoSignature(resp)` verifies the signature against the
embedded key and returns its fingerprint — compare that fingerprint against an
out-of-band trusted value in production.

## `lib/grpcpq` — gRPC building blocks

Two independent protections: PQ transport (nothing to configure — grpc-go
inherits Go's TLS defaults) and optional ML-DSA request authentication.

```go
creds, _ := grpcpq.ServerTransportSecurity(cert)
srv := grpc.NewServer(
    grpc.Creds(creds),
    grpc.ChainUnaryInterceptor(          // modern API — see gotcha below
        grpcpq.PQInfoUnaryInterceptor(), // records negotiated group per RPC
        grpcpq.MLDSAAuthUnaryInterceptor(grpcpq.AuthOptions{
            Trusted: trustedKeys,        // []pqsig.PublicKey allowlist
        }),
    ),
    grpc.ChainStreamInterceptor(grpcpq.PQInfoStreamInterceptor()),
)
grpcpq.RegisterGreeter(srv, grpcpq.NewGreeterServer(logger))
```

- Server-side handlers read the negotiated group with
  `grpcpq.PQInfoFromContext(ctx)`; the reference `GreeterServer` returns it in
  every reply's `pq` field (`SayHello`, and `StreamGreetings` with 5 greetings
  150 ms apart).
- Clients attach identity with
  `grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(kp))`
  (and the stream counterpart).
- `TrustedKeysFromDirectory(dir)` loads a `*.pub` PEM allowlist.
- The auth protocol (metadata keys, signed payload, replay/skew checks) is
  specified on the [gRPC Request Auth](gRPC-Request-Auth.md) page.

> **grpc-go gotcha:** on grpc-go v1.85 the *deprecated*
> `grpc.UnaryInterceptor`/`grpc.StreamInterceptor` server options stall unary
> RPCs with hand-composed chains (headers sent, request body never
> dispatched → `DeadlineExceeded`). Use the `Chain*` APIs exclusively — the
> note is also documented next to `grpcpq.ChainInterceptors`.

## `lib/aws` — local-only AWS SDK examples

`awsx.Config(ctx, endpoint)` accepts **only** loopback, `localhost`,
`localstack`, or `floci` hostnames, injects static fake credentials
(`test`/`test`), region `us-east-1`, and never loads user profiles or
environment endpoint overrides. `awsx.NewHTTPClient(report)` reports the
negotiated TLS group for HTTPS responses — and explicitly reports
`HTTP: no TLS or PQ transport` for plain HTTP, which is what Floci serves.

`lib/aws/{s3,kms,secretsmanager,dynamodb,eventing}` wrap SDK v2 operations for the
standalone examples. Run them against a local Floci emulator:

```sh
AWS_ENDPOINT_URL=http://127.0.0.1:4566 go run ./examples/aws/s3
AWS_ENDPOINT_URL=http://127.0.0.1:4566 go run ./examples/aws/eventing
```

`eventing.Fanout` demonstrates a topic subscription, a scoped SQS queue
policy, raw message delivery, receipt handling, and local resource cleanup.

Floci's HTTP endpoint cannot demonstrate PQ TLS — these examples show SDK
plumbing, not transport security. See [Docker Examples](Docker-Examples.md).

## `lib/oqsx` — optional liboqs path (build tag)

The default module build uses Go's standard library and has no cgo.
`lib/oqsx` and `examples/liboqs/kemtcp` sit behind the `liboqs` build tag and
need the C liboqs library (0.16.0, pinned by commit in
`deploy/Dockerfile.liboqs`; Go bindings liboqs-go v0.16.0). `make
docker-liboqs` builds the container. The TCP KEM example is intentionally
**unauthenticated**; it demonstrates encapsulation and decapsulation, not a
secure channel. Use `pqchan` or TLS for authenticated application traffic.

## The three service patterns

### 1. REST API — quantum-safe TLS + PQ-signed responses

See `lib/restapi` above, and `examples/rest` for a standalone program. The
golden rule applies: build configs with `tlsq` (or hand-roll them following
the [Why Post-Quantum?](Why-Post-Quantum.md) guide) and never set
`CurvePreferences`.

### 2. gRPC service — PQ transport + ML-DSA request authentication

See `lib/grpcpq` above, `examples/grpc/{server,client}`, and the
[gRPC Request Auth](gRPC-Request-Auth.md) spec. The proto lives in
`proto/greeter/v1/greeter.proto` (regeneration instructions in
[Development](Development.md)).

### 3. Service-to-service — the `pqchan` channel

See `lib/pqchan` above, `examples/s2s/{orders,warehouse}`,
`examples/peers`, and the [PQChan Protocol](PQChan-Protocol.md) spec.

## What is post-quantum where?

| Layer | Mechanism | PQ? |
|---|---|---|
| TLS key exchange | X25519MLKEM768 hybrid (auto-negotiated) | ✓ hybrid |
| TLS record protection | AES-GCM / ChaCha20-Poly1305 | ✓ (symmetric KEM-resistant) |
| TLS certificate signature | ECDSA P-256 by default; optional ML-DSA-65 X.509 | classical default; PQ signature with explicit ML-DSA certificate |
| REST response signatures | ML-DSA-65 | ✓ |
| gRPC request auth | ML-DSA-65 signatures in metadata | ✓ |
| `pqchan` handshake | ML-KEM-768 + X25519 + ML-DSA mutual auth | ✓ |
| `pqchan` records | AES-256-GCM, sequence-bound | ✓ |
| `lib/hpke` seal/open | X-Wing MLKEM768-X25519 hybrid suite (default) | ✓ hybrid |

Go 1.27's `crypto/x509` and `crypto/tls` support ML-DSA certificates in TLS
1.3; see [Certificate Signing](Certificate-Signing.md). Key exchange and
certificate signature must each be verified. The default self-signed demo
certificate remains ECDSA for interoperability.
