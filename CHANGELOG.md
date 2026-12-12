# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0, breaking changes may arrive in MINOR releases
with a deprecation note here; from `v1.0.0` onward the strict semver
contract applies. See [docs/Development.md](docs/Development.md) for the
release procedure — tags are the single source of truth for versions (the
binary reports `dev` when built outside a tagged release). Merges to
`master` create patch releases by default; `minor:` and `major:` commit
subject prefixes select larger version bumps.

## [Unreleased]

### Added

- Automatic releases after merges to `master`: patch by default, or minor
  and major versions when commit subjects start with `minor:` or `major:`.

## [0.1.0] - 2026-12-06

Initial release: a one-stop toolkit for preparing Go services for the
post-quantum era, built purely on the Go standard library — no cgo and no
third-party crypto on the default path. Every post-quantum claim is
verified (negotiated TLS groups and ML-DSA signatures are asserted, never
assumed).

### Added

- **`lib/` package suite** (the importable product):
  - `tlsq` — quantum-safe TLS configuration builders (CurvePreferences
    deliberately never set), negotiated-group inspection and naming,
    self-signed / private-CA / ML-DSA-65 X.509 certificate tooling.
  - `mlkemx` — ML-KEM (FIPS 203) helpers: parameter sets, encapsulation,
    PEM persistence, FIPS size tables.
  - `pqsig` — ML-DSA (FIPS 204) helpers: context-bound signing and
    verification, PEM persistence, fingerprints.
  - `hybrid` — the TLS 1.3 `X25519MLKEM768` construction as an explicit,
    inspectable API with HKDF channel-key derivation.
  - `pqchan` — mutually authenticated service-to-service channel: hybrid
    ML-KEM+X25519 handshake, ML-DSA mutual identity, AES-256-GCM records
    with sequence binding, explicit/TOFU trust models, full wire spec.
  - `restapi` — quantum-safe REST scaffold: PQ headers and logging,
    `/pqinfo`, ML-DSA-signed `/echo`, `/.well-known/pq-policy`.
  - `grpcpq` — gRPC PQ-info interceptors plus optional ML-DSA request
    authentication with replay and clock-skew protection.
  - `aws/awsx` + `gcp/gcs` + `azure/blob` — official SDK examples
    restricted to local emulators with fake credentials.
  - `oqsx` — optional liboqs KEM helpers behind the `liboqs` build tag.
- **`gopq` CLI**: `keys`, `kem`, `sig`, `check`, `tlsconfig`, `bench`,
  `rest`, `grpc`, `s2s`, `version`.
- **Runnable examples** for every core package — executed and
  output-checked by `go test`, rendered on pkg.go.dev — plus standalone
  example programs (REST, gRPC, pqchan peers, certificate signing, TLS
  inspection, MySQL, AWS/GCP/Azure emulators, liboqs TCP KEM).
- **Interop-verified Docker topologies**: nginx with OpenSSL 3.5 hybrid
  TLS, MySQL 26.10 (`force_pqc`, ML-DSA certificates, PQC inventory),
  pqchan peers, Go-to-Go ML-DSA certificate TLS, Floci/GCS/Azurite local
  cloud emulators. All published ports bind to loopback.
- **Kubernetes Helm charts** (REST/gRPC deployment, pqchan peers) and a
  Cloudflare workerd edge probe.
- **Documentation wiki** (`docs/`, synced to GitHub): why post-quantum +
  the TLS "golden rule" + group-ID table, CLI reference, library guide,
  pqchan wire protocol spec, gRPC request-auth spec, security notes with
  trust-model caveats.
- **CI and security**: 3-OS test matrix, race detector, Docker
  integration, CodeQL, govulncheck, gosec, dependency review, Dependabot,
  SHA-pinned actions, read-only workflow tokens.
- **Release tooling**: tag-driven semver (version/commit/date injected at
  build time; untagged builds report `dev`), cross-compiled static
  binaries — macOS arm64/amd64, Linux amd64/arm64/armv7, Windows
  amd64/arm64 — published to GitHub Releases with SHA-256 checksums.
