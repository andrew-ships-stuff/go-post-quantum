# go-post-quantum

<!--
  docs/ is the source of truth for the GitHub wiki; Home.md is the wiki's
  home page. The wiki-sync workflow (.github/workflows/wiki-sync.yml) mirrors
  this directory to the wiki on every push to master and rewrites links for
  the wiki: `Page-Name.md` -> `Page-Name` (inter-page) and `../FILE.md` ->
  absolute github.com blob URLs (repo-only files). Do not hand-edit the wiki.
-->

**Hands-on post-quantum cryptography examples for Go services.**

A `gopq` cobra CLI, an importable `lib/` package suite, and three runnable
service patterns — **REST**, **gRPC**, and **service-to-service channels** —
using NIST-standardized primitives from the Go standard library. TLS offers
PQ key exchange by default; inspect each negotiated group to confirm it.
`pqchan` is an educational protocol; read [Security Notes](Security-Notes.md)
before deploying these patterns.

| Primitive | Standard | Where it's used here |
|---|---|---|
| **ML-KEM-768/1024** (Kyber) | FIPS 203, `crypto/mlkem` | TLS hybrid key exchange; `pqchan` key establishment |
| **ML-DSA-44/65/87** (Dilithium) | FIPS 204, `crypto/mldsa` | Response signing, gRPC request auth, `pqchan` mutual auth |
| **X25519MLKEM768** | IANA group `0x11ec`, `crypto/tls` | PQ-capable TLS, offered by default (Go 1.24+); verify negotiation |
| **AES-256-GCM + HKDF-SHA256** | RFC 5116 / RFC 5869 | `pqchan` record protection, channel-key derivation |

The default cryptographic path uses no cgo or third-party crypto. Release
binaries use `CGO_ENABLED=0`.

## Wiki map

| Page | What it covers |
|---|---|
| [Why Post-Quantum?](Why-Post-Quantum.md) | The threat model, NIST standards, the Go version timeline, the TLS "golden rule", and the full quantum-safe TLS configuration guide |
| [CLI Reference](CLI-Reference.md) | Every `gopq` command, flag, default, and sample output |
| [Library Guide](Library-Guide.md) | The `lib/` packages, their APIs, and the three service patterns (REST, gRPC, service-to-service) |
| [pqchan Protocol](PQChan-Protocol.md) | Wire-level spec of the `pqchan` handshake, key schedule, and record format |
| [gRPC Request Auth](gRPC-Request-Auth.md) | The ML-DSA request-authentication protocol: metadata, signed payload, replay and clock-skew protection |
| [Docker Examples](Docker-Examples.md) | Local Compose topologies: REST, gRPC, pqchan, nginx, MySQL 26.10, and Floci AWS emulation |
| [GCP Examples](GCP-Examples.md) | Cloud Storage with the official Go SDK and a local HTTP emulator |
| [Azure Examples](Azure-Examples.md) | Blob Storage with the official Go SDK and local Azurite |
| [Kubernetes and Helm](Kubernetes-Helm.md) | REST and gRPC deployments with mounted certificates and PQ readiness checks |
| [Certificate Signing](Certificate-Signing.md) | ECDSA and ML-DSA-65 X.509 CA issuance, TLS verification, and application signatures |
| [Cloudflare and workerd](Cloudflare-Workerd.md) | Local Worker to Go origin group measurement and Cloudflare settings |
| [Security Notes](Security-Notes.md) | Threat-model caveats, trust models, secret hygiene, and known limitations |
| [Development](Development.md) | Repository layout, dev loop, Makefile targets, CI, and contributing workflow |

## Repository layout

```
cmd/            cobra CLI (thin layer over lib/)
docs/           this wiki (source of truth; synced to the GitHub wiki)
examples/       standalone Go, MySQL, AWS, GCP, Azure, cert, peer, and liboqs programs
deploy/         Dockerfiles, Compose files, nginx and MySQL configuration
lib/            the importable product (see Library Guide)
gen/            protoc-generated gRPC stubs (committed)
proto/          .proto sources (proto/greeter/v1/greeter.proto)
assets/         repo logo
```

Start with the [README](../README.md) for build/run instructions, or jump
straight into the [CLI Reference](CLI-Reference.md) if you already have Go
1.27.5+ installed.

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
