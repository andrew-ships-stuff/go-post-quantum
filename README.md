<p align="center">
  <img src="assets/go-post-quantum-logo.png" alt="go-post-quantum — post-quantum cryptography for Go services" width="520">
</p>

# go-post-quantum

[![CI](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/ci.yml)
[![Security](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/security.yml/badge.svg)](https://github.com/andrew-ships-stuff/go-post-quantum/actions/workflows/security.yml)
[![pkg.go.dev](https://pkg.go.dev/badge/github.com/andrew-ships-stuff/go-post-quantum.svg)](https://pkg.go.dev/github.com/andrew-ships-stuff/go-post-quantum)

**Hands-on post-quantum cryptography examples for Go services.**

A `gopq` cobra CLI, an importable `lib/` package suite, and three runnable
service patterns — **REST**, **gRPC**, and **service-to-service channels** —
using NIST-standardized post-quantum primitives from the Go standard library.
The TLS demos offer PQ key exchange; inspect the negotiated group to confirm
it on each connection. `pqchan` is an educational protocol; see
[Security Notes](docs/Security-Notes.md) before deploying these patterns.

| Primitive | Standard | Where it's used here |
|---|---|---|
| **ML-KEM-768/1024** (Kyber) | FIPS 203, `crypto/mlkem` | TLS hybrid key exchange; `pqchan` key establishment |
| **ML-DSA-44/65/87** (Dilithium) | FIPS 204, `crypto/mldsa` | Response signing, gRPC request auth, `pqchan` mutual auth; optional ML-DSA-65 X.509 TLS certificates |
| **X25519MLKEM768** | IANA group `0x11ec`, `crypto/tls` | PQ-capable TLS, offered by default (Go 1.24+); verify negotiation |
| **HPKE (X-Wing default)** | RFC 9180 + draft-ietf-hpke-pq, `crypto/hpke` | `lib/hpke` — standardized public-key encryption; X-Wing (MLKEM768-X25519) hybrid suite |
| **AES-256-GCM + HKDF-SHA256** | RFC 5116 / RFC 5869 | `pqchan` record protection, channel-key derivation |

The default cryptographic path uses no cgo or third-party crypto. Release
binaries are built with `CGO_ENABLED=0`.

## Contents

- [Requirements](#requirements)
- [Building](#building)
- [60-second tour](#60-second-tour)
- [Use it in your own projects](#use-it-in-your-own-projects)
- [Documentation (wiki)](#documentation-wiki)
- [Contributing and security](#contributing-and-security)

## Requirements

| Tool | Version | Notes |
|---|---|---|
| Go | **1.27.5+** | `go.mod` pins `go 1.27.5`; `GOTOOLCHAIN=auto` fetches newer/older toolchains automatically |
| git | recent | used only to clone and contribute; the build has no Git version requirement |
| Docker | any recent | optional — only for container packaging |
| protoc + plugins | optional | only to regenerate `gen/greeter/v1` from `proto/` |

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

Or skip the clone entirely — `go install github.com/andrew-ships-stuff/go-post-quantum@latest`
builds the CLI at the latest release. Prebuilt static binaries for macOS
(arm64/amd64), Linux (amd64/arm64/armv7), and Windows (amd64/arm64) are
attached to every [GitHub Release](https://github.com/andrew-ships-stuff/go-post-quantum/releases)
with SHA-256 checksums; versions follow the [CHANGELOG](CHANGELOG.md) and the
release procedure is documented in the
[Development wiki](docs/Development.md).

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
./bin/gopq check localhost:8443 --insecure --require-pq
./bin/gopq rest call --url https://localhost:8443/pqinfo --insecure

# 5. Serve quantum-safe gRPC and call it
./bin/gopq grpc serve --addr :9443 &
./bin/gopq grpc call --addr localhost:9443 --name Ada

# 6. Probe the real world: is *this* site post-quantum?
./bin/gopq check cloudflare.com

# 7. What does post-quantum cost on this machine?
./bin/gopq bench --quick
```

Every command, flag, and sample output is documented in the
[CLI Reference](docs/CLI-Reference.md).

## Use it in your own projects

The CLI is a demo surface; the `lib/` packages are importable building blocks.
Import any package directly:

```
github.com/andrew-ships-stuff/go-post-quantum/lib/<pkg>
```

Three patterns ship as examples: a PQ-capable **REST** scaffold
(`lib/restapi`), **gRPC** building blocks with optional ML-DSA request auth
(`lib/grpcpq`), and the **`pqchan`** service-to-service channel
(`lib/pqchan`) — plus the primitives (`lib/tlsq`, `lib/mlkemx`, `lib/pqsig`,
`lib/hybrid`, `lib/hpke`) they're built on.

Go 1.27 can also issue and verify ML-DSA-65 X.509 certificates for TLS
1.3. See [Certificate Signing](docs/Certificate-Signing.md) and run
`make mldsa-tls-test` for a verified Go-to-Go handshake. The default demo
certificate remains ECDSA for compatibility; key exchange and certificate
signature are reported separately.

A quick taste — ML-KEM key agreement and ML-DSA signing in one function:

```go
import (
    "github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
    "github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func demo() error {
    kemKey, err := mlkemx.Generate(mlkemx.Set768)
    if err != nil { return err }
    shared, ciphertext := kemKey.Public().Encapsulate()
    recovered, err := kemKey.Decapsulate(ciphertext)
    if err != nil { return err }
    // `shared` == `recovered`: feed it to HKDF + AES-256-GCM to protect traffic.

    signingKey, err := pqsig.Generate(pqsig.DefaultSet()) // ML-DSA-65
    if err != nil { return err }
    message := []byte("hello")
    signature, err := signingKey.Sign(message, "my-protocol/v1") // context-bound
    if err != nil { return err }
    return signingKey.Public().Verify(message, signature, "my-protocol/v1")
}
```

And a PQ-capable REST server in a few lines. Leave
`tls.Config.CurvePreferences` unset to use Go's defaults, then verify the
negotiated group:

```go
import (
    "github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
    "github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

certFile, keyFile, _, _ := tlsq.EnsureCertFiles("certs",
    []string{"localhost"}, []string{"127.0.0.1"}, 90*24*time.Hour)
cert, _ := tlsq.LoadCert(certFile, keyFile)

srv, _ := restapi.NewServer(restapi.Options{
    Addr: ":8443",
    Cert: cert, // Go TLS 1.3 peers can negotiate X25519MLKEM768
    // Identity: kp, // *pqsig.KeyPair → ML-DSA-signed /echo (optional)
})
log.Fatal(srv.ListenAndServe())
```

Full API documentation, the service-to-service channel example, protocol
specs, and security caveats live in the wiki (below).

## Documentation (wiki)

Extended documentation lives in [`docs/`](docs/), which doubles as the source
for the GitHub wiki:

| Page | What it covers |
|---|---|
| [Wiki home](docs/Home.md) | Overview, wiki map, repository layout, references |
| [Why Post-Quantum?](docs/Why-Post-Quantum.md) | Threat model, Go version timeline, the TLS "golden rule" and full configuration guide |
| [CLI Reference](docs/CLI-Reference.md) | Every `gopq` command, flag, default, and sample output |
| [Library Guide](docs/Library-Guide.md) | The `lib/` package APIs and the three service patterns |
| [pqchan Protocol](docs/PQChan-Protocol.md) | Wire-level spec: handshake, key schedule, record format, trust model |
| [gRPC Request Auth](docs/gRPC-Request-Auth.md) | ML-DSA request auth: metadata, signed payload, replay/skew protection |
| [Docker Examples](docs/Docker-Examples.md) | Local Compose topologies: REST, gRPC, pqchan, nginx, MySQL, Floci |
| [GCP Examples](docs/GCP-Examples.md) | Local Cloud Storage SDK example and transport limits |
| [Azure Examples](docs/Azure-Examples.md) | Local Blob SDK example with Azurite |
| [Kubernetes and Helm](docs/Kubernetes-Helm.md) | TLS Secret, chart install, and negotiated-group probe |
| [Certificate Signing](docs/Certificate-Signing.md) | Local ECDSA and ML-DSA-65 CA issuance with RFC 9881 keyUsage validation, TLS verification, application identity |
| [Cloudflare and workerd](docs/Cloudflare-Workerd.md) | Local Worker to Go origin probe and hosted edge caveats |
| [Security Notes](docs/Security-Notes.md) | Caveats, trust models, secret hygiene, known limitations |
| [Development](docs/Development.md) | Dev loop, Makefile, code generation, CI, contributing workflow |

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands, and pull
request guidance, and [AGENTS.md](AGENTS.md) for coding-agent instructions.
Changes to `master` go through pull requests with required CI checks. The CI
workflow tests Go on Linux, macOS, and Windows and runs the local Docker
topologies. The security workflow runs CodeQL, govulncheck, gosec, and PR
dependency review; Dependabot tracks Go modules, Actions, and Docker base
images.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Andrew Lien
