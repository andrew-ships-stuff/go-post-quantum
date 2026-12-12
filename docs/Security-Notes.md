# Security Notes & Caveats

This page collects the security model, the deliberate trade-offs, and the
known limitations of everything in this repository. Read it before using any
pattern in production.

## The posture in one paragraph

Session quantum-safety in TLS comes from the **key exchange** (the
X25519MLKEM768 hybrid, when negotiated), not from the certificate
signature. Application-layer data that needs post-quantum *authenticity* is
additionally signed with ML-DSA (REST `/echo`, gRPC request auth, pqchan
handshake). The default demo certificate is classical ECDSA; Go 1.27 also
supports ML-DSA X.509 and TLS 1.3 signatures. Symmetric record protection (AES-256-GCM,
ChaCha20-Poly1305) is believed quantum-resistant already.

## Hybrids are deliberate

Pure post-quantum key exchange is standardized but young; the hybrid keeps
classical security if ML-KEM ever breaks, and post-quantum security if X25519
ever breaks. This project uses ML-DSA for application identity where stated.
Until a scheme is battle-tested for decades, hybrids are the conservative,
standards-track choice: RFC 9954 (*Hybrid Key Exchange in TLS 1.3*, 2026)
defines the construction, RFC 10024 specifies the TLS ML-KEM hybrid groups,
and NIST SP 800-227 (final, 2025) recommends hybrid key combiners.

## Certificate signatures and interoperability

`lib/tlsq.SelfSigned` defaults to ECDSA P-256 for broad compatibility.
[Certificate Signing](Certificate-Signing.md) adds Go standard-library
ML-DSA-65 CA and server certificates. A Go-to-Go TLS 1.3 handshake with a
verified ML-DSA chain and hybrid key exchange is tested. ML-DSA certificates
follow RFC 9881: `tlsq.ValidateMLDSACertificate` enforces its keyUsage
rules, and `SignMLDSAServerCertificate` applies it to the CA and the issued
leaf. Go 1.27 omits ML-DSA from `signature_algorithms_cert` for middlebox
compatibility; the tested MySQL/OpenSSL 3.5 server rejected a Go client with
its ML-DSA leaf, so the MySQL certificate demo still uses the MySQL CLI. Do
not infer that every TLS peer accepts an ML-DSA certificate from Go-to-Go
success.

## `pqchan` is educational-grade by design

It is a faithful, test-covered protocol (see the `lib/pqchan` tests:
handshake, replay, tamper, cross-direction splice, size limits, trust
rejection, TOFU pinning), but production service-to-service security should
still prefer mTLS/PQ-TLS or a service mesh. Use `pqchan` where you need PQ
*service identity* now, on stock Go. The protocol's limits are specified on
the [PQChan Protocol](PQChan-Protocol.md) page (no key rotation, no session
resumption, no ALPN, no public PKI).

## Trust models and their weaknesses

- **TOFU and `--trust-any` inherit SSH's first-use weaknesses.** A
  man-in-the-middle on the very first connection is trusted. Prefer explicit
  key allowlists (`--trusted-keys`, `TrustFromFiles`, `--trust-mode keys`)
  outside demos. `gopq grpc serve --auth --trust-any` prints a loud warning
  for the same reason.
- **gRPC auth allowlists are fingerprints**, loaded from `*.pub` PEM files
  (`TrustedKeysFromDirectory`). Distribute them out-of-band; the protocol
  authenticates *who signed*, not *who the key belongs to* — bind keys to
  services through your provisioning channel. The signature covers metadata
  (`timestamp`, `nonce`, method), not the request body; TLS protects the body
  only until its termination point.
- **REST `/echo` carries the signing public key in the response** for demo
  convenience. Real deployments must pin or distribute server identities
  out-of-band and compare fingerprints (`restapi.VerifyEchoSignature` returns
  the fingerprint for exactly this).

## Cryptographic gotchas handled here

- **ML-KEM implicit rejection**: a wrong-length-but-invalid ciphertext does
  not error; it yields a *wrong* shared key (FIPS 203). Always verify derived
  keys by use — e.g. via authenticated encryption — rather than assuming
  decapsulation success means validity. `lib/mlkemx` documents this at
  `Decapsulate`.
- **Context binding everywhere signatures cross a boundary**: pqchan binds
  `"go-post-quantum/pqchan/v1/hello"`, REST `/echo` binds
  `"go-post-quantum/restapi/echo/v1"`, gRPC auth binds
  `"go-post-quantum/grpc-auth/v1"`. This prevents signature mix-and-match
  across protocols. Use a distinct, protocol-specific context in your own
  protocols.
- **Replay and reordering**: pqchan records are sequence-bound per direction
  (sequence number is GCM AAD and must match the expected counter exactly);
  gRPC auth adds timestamp skew bounds (default 60 s) and a nonce replay
  cache (TTL 5 min, 8,192 entries) that rejects new requests if full.
- **TOFU pins only authenticated handshakes**: pqchan verifies each ML-DSA
  handshake signature before persisting a first-use identity. A TOFU file
  accepts one peer and rejects replacement identities.

## Kill switches (debugging only)

- `GODEBUG=tlsmlkem=0` — disable the X25519MLKEM768 hybrid group
  process-wide (interoperability debugging).
- `GODEBUG=tlssecpmlkem=0` — disable the NIST-curve hybrids only.

Disabling these makes connections classical; use them to diagnose, not to
run.

## Secret hygiene

- Everything generated at runtime (`keys/`, `certs/`, `*.pem`, `*.key`,
  `*.crt`, `tofu-*.json`) is **gitignored**; private PEMs are written `0600`,
  public files `0644`, key directories `0700`.
- `gopq keys gen` prints the reminder: treat `*.key` files like passwords;
  share only `*.pub` files.
- The AWS examples use fake credentials (`test`/`test`) and a code-enforced
  local-endpoint guard (`lib/aws/awsx`); they must never contact a real AWS
  account. Do not add real credentials, generated certificates, or
  account-specific endpoints to the repository.
- GCP and Azure examples use local HTTP emulators and guarded endpoints.
  Azurite's published development account key is test data and provides no
  transport confidentiality. Neither emulator demonstrates PQ TLS.
- Docker demos keep certs/keys/MySQL data in named volumes; `down -v` deletes
  them. Reset one peer's identity only with a deliberate plan — the other
  side's pin will (correctly) reject it.

## Optional liboqs path

`lib/oqsx` and `examples/liboqs/kemtcp` (build tag `liboqs`) exercise
algorithms beyond NIST via cgo. The TCP KEM example is intentionally
**unauthenticated**: it demonstrates encapsulation and decapsulation, not a
secure channel. Never put it near real traffic; use `pqchan` or TLS for
authenticated application traffic. The default build stays free of cgo.

## Verifying claims, not assuming them

This repository's rule: **a successful build or handshake is not evidence of
PQ**. Every demo verifies the negotiated group:

- `gopq check --require-pq` exits non-zero unless a PQ group was negotiated
  (used as the REST healthcheck and in CI).
- `gopq bench`'s TLS row fails if X25519MLKEM768 is not negotiated per
  iteration.
- The MySQL demos fail unless both the Go TLS state and MySQL's session
  status report an ML-KEM group; `mysql-sign-test` asserts `mldsa65` in
  session status.
- `pqchan` asserts matching transcript hashes on both endpoints.

Apply the same discipline to your own services: inspect
`ConnectionState.CurveID` (Go 1.27+), or `tlsq.Inspect`, and assert
`PostQuantum` before describing a transport as PQ.

## Reporting vulnerabilities

Report suspected vulnerabilities privately through GitHub's vulnerability
reporting form as described in [SECURITY.md](../SECURITY.md). Do not disclose
a working exploit in a public issue.
