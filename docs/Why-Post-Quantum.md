# Why post-quantum, and why now

Two threats make "we'll fix it when quantum computers arrive" a bad plan:

1. **Shor's algorithm** breaks every classical key-exchange and signature
   scheme in use today (RSA, Diffie-Hellman, ECDH/X25519, ECDSA, Ed25519) on a
   sufficiently large quantum computer.
2. **Harvest-now, decrypt-later**: traffic encrypted *today* with classical key
   exchange can be recorded and decrypted *later*. Anything with a long
   confidentiality horizon (credentials, health records, source code, service
   meshes) is already exposed.

NIST finalized the replacements in 2024: **ML-KEM** (FIPS 203, formerly Kyber)
for key encapsulation and **ML-DSA** (FIPS 204, formerly Dilithium) for
signatures. The conservative, standards-track deployment pattern is the
**hybrid**: run the post-quantum mechanism *together with* a classical one so
the connection stays secure even if either component is later broken. That is
exactly what TLS 1.3's `X25519MLKEM768` group is.

## Post-quantum support in Go, version by version

| Go | What landed |
|---|---|
| **1.23** | Experimental `X25519Kyber768Draft00` hybrid curve (`0x6399`) — the era of Gil Adda's article *[Post Quantum Cryptography Web Server in Go 1.23](https://medium.com/cyberark-blog/post-quantum-cryptography-web-server-in-go-1-23-6b95a97b7b5d)* and the [hub-adda/golang-pqc-examples](https://github.com/hub-adda/golang-pqc-examples) repo |
| **1.24** | Finalized `X25519MLKEM768` (`0x11ec`), **enabled by default** for TLS 1.3; `crypto/mlkem` (FIPS 203) |
| **1.27** | `crypto/mldsa` (FIPS 204 signatures); **public `tls.ConnectionState.CurveID`** — the article's reflection hack (`testingOnlyCurveID`) is obsolete; standalone `MLKEM1024` group |

## The 2026 standards landscape

What moved since the 2024 FIPS publications (verified December 2026):

- **NIST IR 8547, final (October 27, 2026)** — *Transition to Post-Quantum
  Cryptography Standards* sets the deprecation timeline for quantum-
  vulnerable algorithms and recommends **ML-KEM-768 as the default parameter
  set** — the set this repository uses for its TLS hybrid and as the
  `lib/mlkemx` default.
- **SP 800-227, final (September 18, 2025)** — *Recommendations for
  Key-Encapsulation Mechanisms*, including hybrid key combiners; the
  standards-track basis for the hybrid posture below.
- **[RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) (July 2026)** —
  *Hybrid Key Exchange in TLS 1.3* defines the general hybrid construction.
  **[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (August 2026)**
  specifies the `X25519MLKEM768`, `SecP256r1MLKEM768`, and
  `SecP384r1MLKEM1024` TLS groups; Go enables the first by default.
- **RFC 9881 (October 2025)** — ML-DSA algorithm identifiers for X.509
  certificates and CRLs; `lib/tlsq` enforces its keyUsage rules (see
  [Certificate Signing](Certificate-Signing.md)).
- **HQC → FIPS 207 (forthcoming)** — [NIST selected
  HQC](https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection)
  on March 11, 2025 as its second KEM for standardization, a code-based
  alternative to ML-KEM. The individual
  [TLS draft](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/)
  proposes HQC-KEM groups; it is not an adopted TLS standard. Go does not
  implement HQC yet.
- **FIPS 206 (FN-DSA) still in development** — the Falcon-based signature
  standard has no public draft as of December 2026; IR 8547 describes it as
  an additional alternative to ML-DSA and SLH-DSA (FIPS 205).
- **SP 800-230, initial public draft (April 13, 2026)** — additional SLH-DSA
  parameter sets for limited-signature use cases.
- **[CNSA 2.0](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf):
  January 1, 2027** — NSA expects new national-security-system deployments
  to be compliant from this date, subject to profile exceptions. Its
  general-purpose asymmetric choices are **ML-KEM-1024** and **ML-DSA-87**;
  LMS and XMSS are allowed for software and firmware signing. This repo's
  ML-KEM-768 default is not a CNSA 2.0 configuration. HQC, SLH-DSA, and
  FN-DSA are not in the published suite.

For a live, certified view of PQ support across runtimes, libraries, and
servers — TLS/SSH hybrid key exchange, ML-KEM, ML-DSA, and SLH-DSA APIs —
see the [pqstatus project](https://getpqstatus.github.io/pqstatus/).

## The golden rule

> **Leave `tls.Config.CurvePreferences` unset for Go's defaults.**
> When it's `nil`, Go's default group list includes the post-quantum hybrid.
> An explicit list of classical curves silently disables post-quantum key
> exchange. `gopq tlsconfig` prints the full guide; `gopq check --classical`
> demonstrates the failure mode live.

## The full TLS configuration guide

The rules below are what `gopq tlsconfig` prints, with the reasoning behind
each rule.

### 1. Use Go 1.24 or newer

Go 1.24 shipped the finalized `X25519MLKEM768` hybrid post-quantum key
exchange (replacing the Go 1.23 experimental `X25519Kyber768Draft00`, curve ID
`0x6399`) and enabled it by default for TLS 1.3. Go 1.27 adds `crypto/mldsa`
signatures, the public `ConnectionState.CurveID` field, and the standalone
`MLKEM1024` group.

### 2. Leave `tls.Config.CurvePreferences` unset for defaults

```
nil (unset)  → Go's defaults apply, INCLUDING X25519MLKEM768. ✓
explicit []  → your list replaces the defaults; if it names only
               classical curves you have silently disabled PQ. ✗
```

The widely-cited Go 1.23-era advice "set CurvePreferences to an empty slice"
still works today (`len==0` falls back to defaults), but leaving the field
unset is clearer and future-proof.

### 3. TLS 1.3 is where PQ lives

The hybrid groups are TLS 1.3 mechanisms (RFC 8446 key shares). TLS 1.2
connections still work, with classical key exchange. Keep `MinVersion` at TLS
1.2 for compatibility. TLS 1.3 is PQ-capable, but a peer may still negotiate
a classical group. To require PQ, inspect and reject a classical negotiated
group, as `tlsq.StrictServerConfig` does.

### 4. Inspect what happened

Go 1.27 exposes the negotiated group directly:

```go
connState.CurveID   // e.g. tls.X25519MLKEM768 (4588 / 0x11ec)
```

(Go 1.23–1.26 needed reflection into the unexported `testingOnlyCurveID`
field — the trick from Gil Adda's article. Still works, but no longer
necessary.) In this repository, `lib/tlsq.Inspect` wraps this into a
human- and machine-readable `Connection` summary.

### 5. Know the kill switches

`GODEBUG=tlsmlkem=0` disables the hybrid group process-wide (for debugging
interoperability issues). `GODEBUG=tlssecpmlkem=0` disables the NIST-curve
hybrids only.

### Recommended server configuration

```go
cfg := &tls.Config{
    Certificates: []tls.Certificate{cert},
    MinVersion:   tls.VersionTLS12,
    // CurvePreferences: intentionally UNSET → defaults include
    // X25519MLKEM768 (hybrid ML-KEM-768 + X25519) for TLS 1.3.
}

srv := &http.Server{
    Addr:      ":443",
    Handler:   mux,
    TLSConfig: cfg,
}
log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
```

### Strict variant (require a negotiated PQ group)

```go
cfg := tlsq.StrictServerConfig(cert)
// Its VerifyConnection callback rejects classical negotiated groups.
```

### Wrong (disables post-quantum key exchange)

```go
cfg := &tls.Config{
    CurvePreferences: []tls.CurveID{
        tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519,
    },
}
```

## Known group IDs (Go 1.27)

| Group | ID | PQ? | Construction |
|---|---|---|---|
| `secp256r1 (P-256)` | `0x17` (23) | no | classical elliptic curve Diffie-Hellman |
| `secp384r1 (P-384)` | `0x18` (24) | no | classical elliptic curve Diffie-Hellman |
| `secp521r1 (P-521)` | `0x19` (25) | no | classical elliptic curve Diffie-Hellman |
| `X25519` | `0x1d` (29) | no | classical elliptic curve Diffie-Hellman (Curve25519) |
| `X25519Kyber768Draft00` | `0x6399` (25497) | yes | experimental Go 1.23 hybrid X25519 + Kyber-768 draft |
| `SecP256r1MLKEM768` | `0x11eb` (4587) | yes | hybrid P-256 ECDH + ML-KEM-768 |
| `X25519MLKEM768` | `0x11ec` (4588) | yes | hybrid X25519 ECDH + ML-KEM-768 (FIPS 203) |
| `SecP384r1MLKEM1024` | `0x11ed` (4589) | yes | hybrid P-384 ECDH + ML-KEM-1024 |
| `ML-KEM-1024` | `0x11ee` (4590) | yes | standalone ML-KEM-1024 (FIPS 203), no classical component |

`lib/tlsq.GroupInfo` resolves any group ID to this table (unknown IDs get a
placeholder name and `PostQuantum=false`), and `gopq check` prints exactly
this information for any TLS server you probe.

## Why hybrid, and not pure post-quantum?

A hybrid construction is secure if *either* component is secure. If Shor's
algorithm ever breaks X25519, ML-KEM still protects the session; if an attack
ever breaks ML-KEM's lattice assumptions, X25519 still protects it. Until a
scheme is battle-tested for decades, hybrids are the conservative,
standards-track choice — which is why NIST, the IETF, Cloudflare, and Google
all ship hybrids rather than pure post-quantum key exchange.

See also: [Security Notes](Security-Notes.md) for the certificate-signature
caveat and [Library Guide](Library-Guide.md) for the `lib/hybrid` package that
exposes the X25519MLKEM768 construction as an inspectable API.
