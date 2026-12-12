# pqchan Protocol (v1)

`lib/pqchan` implements a post-quantum secure channel for service-to-service
communication over TCP, built entirely on Go's standard library
(`crypto/mlkem`, `crypto/mldsa`, `crypto/ecdh`, `crypto/hkdf`,
`crypto/cipher`). This page specifies the wire protocol; the API surface lives
in the [Library Guide](Library-Guide.md), and usage examples in the
[CLI Reference](CLI-Reference.md) (`gopq s2s`).

Two services that each hold an ML-DSA identity key pair and trust each other's
public key can open a mutually authenticated, encrypted, integrity-protected
channel:

```go
orders := pqchan.Dial(ctx, "warehouse:7443", pqchan.Options{...})
orders.Send(Task{...})
var reply Result
orders.Recv(&reply)
```

## Handshake

The handshake mirrors the structure of a (simplified) TLS 1.3 handshake with
post-quantum key exchange:

```
client → server  hello1: ephemeral X25519 public key,
                  ML-KEM-768 encapsulation key, nonce,
                  ML-DSA identity + signature (context-bound)
server → client  hello2: ephemeral X25519 public key,
                  ML-KEM-768 ciphertext (encapsulated to the client key),
                  ML-DSA identity + signature over the full transcript
```

Both handshake messages are length-delimited on the wire:

```
u32be message length || <payload>          (payload ≤ 32 KiB)
```

Payload layouts are fixed, derived from the declared ML-DSA parameter set (no
inner length prefixes):

```
hello1 payload: magic(4) || version(1) || sigset(1) || nonce(32)
               || x25519pub(32) || mlkem768pub(1184)
               || identitypub(sigSetPKSize) || signature(sigSetSigSize)

hello2 payload: magic(4) || version(1) || sigset(1)
               || x25519pub(32) || mlkem768ct(1088)
               || identitypub(sigSetPKSize) || signature(sigSetSigSize)
```

Constants:

| Field | Value |
|---|---|
| `magic` | `"PQCH"` (4 bytes) |
| `version` | `1` |
| `sigset` | `1` = ML-DSA-44, `2` = ML-DSA-65, `3` = ML-DSA-87 |
| ML-DSA context | `"go-post-quantum/pqchan/v1/hello"` |
| Max handshake message | 32 KiB (ML-DSA-87 identities — 2592 B keys + 4627 B sigs — fit comfortably) |

### Signatures

Signatures are computed over the payload with the signature field removed (the
*transcript prefix*), and bound to pqchan via the ML-DSA context string:

- **Client** signs `hello1`'s transcript prefix (magic…identitypub).
- **Server** signs `hello1.payload || hello2`'s transcript prefix — the full
  wire bytes of hello1 (minus its length prefix) followed by hello2 minus the
  signature. This binds the server's response to the client's exact offer.

The server verifies the client's signature before persisting a TOFU pin or
starting the hybrid key exchange. Signature verification itself costs CPU;
deployments should apply ordinary connection and rate limits.

## Key schedule

The hybrid secret is 64 bytes: `X25519 ECDH output || ML-KEM shared secret`
(the custom order used by [`lib/hybrid`](Library-Guide.md), which differs from
RFC 10024's TLS X25519MLKEM768 group). Channel keys are derived with HKDF-SHA256
(RFC 5869), mirroring the spirit of the TLS 1.3 key schedule:

```
PRK        = HKDF-Extract(salt = SHA-256(hello1.payload || hello2.payload),
                          ikm  = hybrid secret)
key_c2s    = HKDF-Expand(PRK, "pqchan v1 client-to-server", 32)  → AES-256-GCM
key_s2c    = HKDF-Expand(PRK, "pqchan v1 server-to-client", 32)  → AES-256-GCM
```

The transcript hash covers the **entire** handshake including signatures, so
any tampering breaks key derivation. `Conn.Info().TranscriptHash` exposes it
(both sides must agree — `gopq s2s demo` asserts this).

With ML-DSA-65 identities the handshake costs 12,902 bytes on wire: hello1
payload 6,515 B + hello2 payload 6,387 B (4 B length prefixes each on top).

## Record format

After the handshake, every message is one authenticated record:

```
type(1) || seq(8, big endian) || ctLen(2, big endian) || ciphertext || tag
```

| Field | Notes |
|---|---|
| `type` | `0x17` = application data, `0x16` = close notify |
| `seq` | per-direction 64-bit sequence number, starting at 0 |
| `ctLen` | ciphertext + 16-byte GCM tag (bounds the record on the wire) |
| nonce | `4 zero bytes || seq` — direction-keyed and sequence-derived, never reused |
| AAD | the first 9 header bytes (`type || seq || ctLen`) |

The sequence number is also the AEAD **additional authenticated data**, so
records cannot be reordered, replayed, truncated, or spliced across directions
without detection: the reader requires `seq` to equal its expected counter
exactly, and GCM authentication covers the header.

- Payloads are JSON (`Conn.Send` marshals, `Conn.Recv` unmarshals).
- Max plaintext: `DefaultMaxMessageSize` = 65,519 bytes (the 16-bit length
  field minus the GCM tag), configurable via `Options.MaxMessageSize`.
- Unknown record types are ignored (forward compatibility); a close-notify
  record surfaces to `Recv` as `io.EOF`.
- Handshake timeout: `Options.HandshakeTimeout`, default 10 s (or the context
  deadline, whichever comes first).

## Trust model

`pqchan` is not a replacement for mTLS in a public PKI. Identity trust is
explicit or TOFU:

| Mode | Constructor | Behavior |
|---|---|---|
| Explicit (recommended) | `TrustKeys(pubs...)`, `TrustFromFiles(paths...)`, `TrustFromGlob(pattern)` | Fixed set of authorized ML-DSA public keys (fingerprints); unknown peers rejected. The glob constructor rejects an empty match. Distribute service identities out-of-band. |
| TOFU | `TrustTOFU(path)` | First peer identity with a valid handshake signature is pinned to a JSON file (`{"version":1,"pins":{fingerprint:{key_pem,fingerprint,pinned_at}}}`), written atomically (tmp + rename, mode `0600`). Each file accepts exactly one peer; replacement keys are rejected. Convenient for demos/self-hosted; inherits SSH's first-use weakness — a MITM on the *very first* connection is trusted. |

Older demo runs may have accumulated multiple pins in one file. The loader
rejects that ambiguous state; inspect it and recreate the demo trust file
only after confirming the intended peer identity out of band.

`gopq s2s serve/call` map these to `--trust-mode keys` (allowlist glob
`keys/*.peer.pub`) and `--trust-mode tofu` (pin file
`keys/tofu-<name>.json`).

## Security properties

- **Confidentiality against quantum computers**: the session secret depends on
  ML-KEM-768 (FIPS 203), so harvest-now-decrypt-later attackers cannot recover
  it with a future quantum computer. The X25519 component keeps classical
  security guarantees too (hybrid construction).
- **Mutual authentication**: both endpoints prove possession of their ML-DSA
  (FIPS 204) identity keys by signing the handshake transcript; signatures are
  context-bound to pqchan so they cannot be replayed in other protocols.
- **Forward secrecy of the classical component**: ephemeral X25519 keys per
  session.
- **Transcript binding**: the key schedule hashes the entire transcript, so
  any tampering breaks key derivation.
- **Record integrity, replay, reordering protection**: sequence-bound AES-GCM
  records per direction.

## What it does NOT do

- It is not a replacement for mTLS in a public PKI; integrate identities with
  your service mesh / SPIFFE-style infrastructure in production.
- No key rotation, no session resumption, no ALPN.
- It is **educational-grade by design**: a faithful, test-covered protocol
  (tests cover handshake, replay, tamper, cross-direction splice, size limits,
  trust rejection, and TOFU pinning), but production service-to-service
  security should still prefer mTLS/PQ-TLS or a service mesh. Use `pqchan`
  where you need PQ *service identity* now, on stock Go.

See [Security Notes](Security-Notes.md) for the broader caveats.
