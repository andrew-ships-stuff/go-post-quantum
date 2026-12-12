# gRPC Request Authentication (ML-DSA)

`lib/grpcpq` can layer two independent post-quantum protections on a gRPC
service. This page specifies the second one — application-layer request
authentication — in wire detail; the API surface lives in the
[Library Guide](Library-Guide.md).

1. **Transport security (network layer)**: gRPC over TLS 1.3. Because grpc-go
   uses `crypto/tls` under the hood, Go 1.24+ automatically offers the
   X25519MLKEM768 hybrid post-quantum key exchange on every TLS 1.3
   connection — no gRPC-specific configuration is needed. Leave
   `CurvePreferences` unset for Go's defaults. Per-RPC interceptors surface the
   negotiated group so you can observe and assert PQ negotiation.
2. **Request authentication (application layer)**: ML-DSA (FIPS 204) signed
   request metadata — the topic of this page. Each RPC carries a signature
   over `timestamp‖nonce‖method`, produced with the caller's ML-DSA identity
   key. The server verifies it against an allowlist (or, in explicit demo
   mode, accepts any valid signature). This gives you post-quantum *service
   identity* on top of transport that is post-quantum when a PQ group is
   negotiated — the same pattern a
   zero-trust service mesh would use.

## Metadata keys

The proof travels in four gRPC metadata headers:

| Key | Content |
|---|---|
| `x-pq-signature` | base64 ML-DSA signature |
| `x-pq-public-key` | base64 encoded ML-DSA public key (raw bytes; the set is derived, see verification below) |
| `x-pq-timestamp` | unix nanoseconds, decimal string |
| `x-pq-nonce` | hex, 16 random bytes |

Exported constants: `MetadataSignature`, `MetadataPublicKey`,
`MetadataTimestamp`, `MetadataNonce`.

## Signed payload

The canonical signed payload is:

```
timestamp(8 bytes, big endian int64) || nonce(16 bytes) || full method name
```

The "full method name" is the gRPC `/package.Service/Method` string. The
signature is an ML-DSA signature over exactly these bytes, bound to the
protocol via the context string:

```
AuthContext = "go-post-quantum/grpc-auth/v1"
```

The request message body is not signed. TLS protects it in transit, but this
metadata proof does not attest to a body after TLS termination or through a
proxy that can alter the request. Sign a canonical body digest in the
application protocol if that property is required.

Context binding prevents signature mix-and-match: a signature produced for
gRPC auth cannot be replayed as a pqchan handshake signature or a REST
`/echo` response signature (each has its own context).

## Server verification (in order)

`verifyAuthMetadata` performs, per RPC:

1. **Presence** — all four metadata keys must be present and non-empty.
   Missing signature ⇒ `missing x-pq-signature metadata (client not using
   ML-DSA auth?)`.
2. **Clock skew** — `|now − timestamp|` must be within `MaxClockSkew`
   (default **60 s**). Bounds the replay window and rejects stale clients.
3. **Nonce format** — must decode as hex and be exactly 16 bytes.
4. **Signature verification** — the wire format carries raw encoded keys with
   no set marker, so the server tries each parameter set (44, 65, 87) until
   one verifies. A failure across all sets ⇒ `signature verification failed`.
5. **Allowlist** — unless `AllowAny` is set, the caller's key fingerprint must
   match one of `AuthOptions.Trusted` (`[]pqsig.PublicKey`, e.g. loaded with
   `TrustedKeysFromDirectory(dir)` from `*.pub` PEM files). Otherwise ⇒
   `caller key … is not trusted`.
6. **Replay cache** — the key `fingerprint|nonce|timestamp` is remembered in
   an in-memory cache (TTL **5 minutes**, cap **8,192** entries). When full,
   expired entries are removed; if still full, new requests are rejected so
   replay protection cannot silently weaken.

`AllowAny` accepts any caller whose signature verifies against the key it
presents — DEMO/DEBUG ONLY, equivalent to no authentication beyond possession
of a valid key. The CLI surfaces it as `--trust-any` with a loud warning.

## Wiring

Server (unary + streaming):

```go
grpcpq.MLDSAAuthUnaryInterceptor(grpcpq.AuthOptions{Trusted: trustedKeys})
grpcpq.MLDSAAuthStreamInterceptor(grpcpq.AuthOptions{Trusted: trustedKeys})
```

Client:

```go
grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(keyPair))
grpc.WithChainStreamInterceptor(grpcpq.MLDSAAuthStreamClientInterceptor(keyPair))
```

`AuthOptions` fields: `Trusted` (allowlist), `AllowAny` (demo mode),
`MaxClockSkew` (default 60 s), `Logger` (diagnostics; default discard).
Each interceptor owns its own replay cache.

> **Compose interceptors with the modern API.** On grpc-go v1.85 the
> *deprecated* `grpc.UnaryInterceptor` / `grpc.StreamInterceptor` server
> options stall unary RPCs (headers sent, request body never dispatched →
> `DeadlineExceeded`) when hand-composed chains are involved. Use
> `grpc.ChainUnaryInterceptor` / `grpc.ChainStreamInterceptor` /
> `grpc.WithChain*Interceptor`. The package's `ChainInterceptors` helper is
> deprecated for the same reason; it remains only for callers that need a
> single composed `grpc.UnaryServerInterceptor` value.

## Transport-side PQ info per RPC

Independently of auth, `PQInfoUnaryInterceptor` / `PQInfoStreamInterceptor`
extract the TLS connection state behind the RPC (grpc-go hands back
`credentials.TLSInfo`) and store a `PQInfo` — group name, group ID,
description, cipher suite, TLS version, `PostQuantum` bool — in the request
context. Handlers read it with `PQInfoFromContext(ctx)`; the reference
`GreeterServer` (`RegisterGreeter(srv, NewGreeterServer(logger))`) returns it
in every `HelloReply.pq` field, for both `SayHello` and `StreamGreetings`
(5 greetings, 150 ms apart).

## CLI walkthrough

```sh
# terminal 1 — server requiring ML-DSA auth, trusting any valid signature (demo):
gopq grpc serve --addr :9443 --auth --trust-any

# terminal 2 — signed client (identity auto-created at certs/grpc-client.sig.key):
gopq grpc call --addr localhost:9443 --auth --name Ada

# production-shaped: allowlist instead of --trust-any
gopq grpc serve --addr :9443 --auth --trusted-keys keys/callers
gopq grpc call --addr localhost:9443 --auth        # key must be in the allowlist
```

An unsigned client against an `--auth` server is rejected with:

```
error: rpc error: code = Unknown desc = grpcpq: missing x-pq-signature metadata (client not using ML-DSA auth?)
```

The reference proto is `proto/greeter/v1/greeter.proto`
(`SayHello`, `StreamGreetings`, `HelloReply.pq`); regeneration instructions
are in [Development](Development.md).
