# Certificate and message signing

This repository has two distinct signature paths:

| Purpose | Key and signature | Where verification happens |
|---|---|---|
| TLS server identity | ECDSA P-256 X.509 in the Go standard library | TLS client validates the CA chain and SAN |
| Application or peer identity | ML-DSA-65 | `pqchan`, gRPC request auth, or REST response verifier |

The TLS **key exchange group** is a third property. An ECDSA certificate can
be used on a TLS 1.3 connection that negotiated `X25519MLKEM768`; the
certificate itself has a classical signature. `crypto/x509` in Go 1.27.4
does not validate ML-DSA certificates. See [Security Notes](Security-Notes.md)
and the separate MySQL CLI demonstration in [Docker Examples](Docker-Examples.md).

## Issue and verify a local TLS server certificate

The standard-library [certsign example](../examples/certsign/main.go) creates
a local ECDSA CA, issues a leaf with a Kubernetes Service DNS SAN and localhost
SAN, and verifies the leaf against the CA before writing files:

```sh
go run ./examples/certsign \
  -dir certs/signed-demo -dns demo-gopq.gopq-demo.svc
```

It writes `ca.crt`, `ca.key`, `server.crt`, and `server.key` under the ignored
`certs/` directory. Keep `ca.key` private and out of the cluster; mount only
the issued server certificate and server key in the service. The example CA
is for local learning and is regenerated on every run.

Use the signed certificate with the CLI:

```sh
go run . rest serve --addr :18443 \
  --cert-dir certs/signed-demo --strict-tls13 --no-sign
```

`gopq check` currently uses the system CA pool or `--insecure`; it has no
custom CA flag. For local hostname and chain verification, the Go
`tlsq.LoadCertPool` and `tlsq.ClientConfig` functions accept `ca.crt`:

```go
pool, err := tlsq.LoadCertPool("certs/signed-demo/ca.crt")
if err != nil { log.Fatal(err) }
cfg := tlsq.ClientConfig("localhost", pool, false)
conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5*time.Second},
    "tcp", "localhost:18443", cfg)
if err != nil { log.Fatal(err) }
defer conn.Close()
state := conn.ConnectionState()
info := tlsq.Inspect(&state)
if !info.Group.PostQuantum { log.Fatalf("classical KEX: %s", info.Group.Name) }
```

The [Kubernetes and Helm](Kubernetes-Helm.md) example uses the same leaf in a
Secret. In real deployments, use your normal CA issuance, rotation, and trust
distribution process, with the actual Service DNS names in the SAN.

## Sign with ML-DSA

Generate an application identity separately from the TLS key:

```sh
go run . keys gen --dir keys --name orders --sig 65
go run . keys inspect keys/orders.sig.pub
```

The private `keys/orders.sig.key` signs messages; distribute only
`keys/orders.sig.pub` to verifiers. `pqsig.KeyPair.Sign(message, context)`
and `PublicKey.Verify(message, signature, context)` bind the signature to an
application context. The [Library Guide](Library-Guide.md) has Go examples.
The pod to pod chart below uses these public keys as an explicit trust set.
