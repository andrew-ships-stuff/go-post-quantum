# Certificate and message signing

This repository has two distinct signature paths:

| Purpose | Key and signature | Where verification happens |
|---|---|---|
| TLS server identity | ECDSA P-256 or ML-DSA-65 X.509 in Go 1.27 | TLS client validates the CA chain and SAN |
| Application or peer identity | ML-DSA-65 | `pqchan`, gRPC request auth, or REST response verifier |

The TLS **key exchange group** is a third property. Either certificate type
can be used on a TLS 1.3 connection that negotiated `X25519MLKEM768`.
Go 1.27.5's `crypto/x509` can create and verify ML-DSA certificates, and
`crypto/tls` can use them in TLS 1.3. A peer must support the ML-DSA TLS
signature scheme; certificate support alone does not ensure interoperability.

## Issue and verify a local TLS server certificate

The standard-library [certsign example](../examples/certsign/main.go) creates
a local ECDSA or ML-DSA-65 CA, issues a leaf with a Kubernetes Service DNS SAN
and localhost SAN, and verifies the leaf against the CA before writing files:

```sh
go run ./examples/certsign \
  -algorithm ecdsa -dir certs/ecdsa-demo -dns demo-gopq.gopq-demo.svc
go run ./examples/certsign \
  -algorithm mldsa65 -dir certs/mldsa-demo -dns demo-gopq.gopq-demo.svc
```

It writes `ca.crt`, `ca.key`, `server.crt`, and `server.key` under the ignored
`certs/` directory. Keep `ca.key` private and out of the cluster; mount only
the issued server certificate and server key in the service. The example CA
is for local learning and is regenerated on every run.

Use the signed certificate with the CLI:

```sh
go run . rest serve --addr :18443 \
  --cert-dir certs/mldsa-demo --strict-tls13 --no-sign
```

In another terminal, verify both the CA chain and negotiated group:

```sh
go run . check localhost:18443 --ca-file certs/mldsa-demo/ca.crt --require-pq
```

The output should report `Cert verified: true`, `Leaf signature: ML-DSA-65`,
and a PQ key exchange group such as `X25519MLKEM768`. The same check works
with `certs/ecdsa-demo/ca.crt` when the ECDSA server is running. `--insecure`
skips certificate verification and cannot be combined with `--ca-file`.
Run `make mldsa-tls-test` to verify the same ML-DSA certificate and hybrid
key exchange in a local Docker topology.
For Go callers, `tlsq.LoadCertPool` and `tlsq.ClientConfig` also accept a
private CA:

```go
pool, err := tlsq.LoadCertPool("certs/mldsa-demo/ca.crt")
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

The local MySQL ML-DSA certificate topology still uses the MySQL CLI. In
Go 1.27.5, `crypto/tls` omits ML-DSA from its
`signature_algorithms_cert` ClientHello extension for middlebox compatibility;
the tested MySQL/OpenSSL 3.5 server rejected this Go client's handshake even
though Go-to-Go ML-DSA TLS passed. See [Docker Examples](Docker-Examples.md).

## RFC 9881 conformance

RFC 9881 ("Internet X.509 Public Key Infrastructure — Algorithm Identifiers
for ML-DSA", October 2025) fixes how ML-DSA appears in certificates and CRLs.
The standard library and this package cover it in layers:

- **Encoding (§2–§4).** Go's `crypto/x509` encodes the three ML-DSA OIDs
  `2.16.840.1.101.3.4.3.17/18/19` (ML-DSA-44/65/87) with absent parameters
  and the fixed public-key sizes the RFC specifies, and rejects certificates
  that deviate.
- **keyUsage (§5).** Go does not enforce the RFC's keyUsage bit rules, so
  `tlsq.ValidateMLDSACertificate` does: when the extension is present it must
  set at least one of `digitalSignature`, `nonRepudiation`, `keyCertSign`, or
  `cRLSign`, and must not set `keyEncipherment`, `dataEncipherment`,
  `keyAgreement`, `encipherOnly`, or `decipherOnly`, because ML-DSA keys
  cannot establish keys or encrypt data. `SignMLDSAServerCertificate` runs
  the check on the CA before issuing and on the leaf before returning it;
  call it on certificates from other sources before trusting them.
- **HashML-DSA (§8.3).** The RFC bars HashML-DSA keys from PKIX; Go neither
  creates nor parses them, so the restriction holds by construction.
- **Private keys (§6–§8.2).** Go marshals ML-DSA private keys as PKCS#8 in
  the compact seed format the RFC recommends, and `mldsa.PrivateKey` carries
  only the seed, so the §8.2 seed-consistency check is satisfied by
  construction.

Certificate signatures use the empty ML-DSA context string per §3; the
application-context binding in `pqsig` is a separate mechanism and does not
apply to X.509 verification.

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
