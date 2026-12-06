# Cloudflare and local workerd

`deploy/workerd` is a local Worker that fetches the Go REST service over HTTPS
through a single `ExternalServer` binding. The Go origin sends its negotiated
TLS group in `X-PQ-*` response headers; the Worker returns that measurement as
JSON. Its `?require-pq=1` option returns HTTP 502 when the **workerd-to-origin**
hop did not negotiate a known PQ group.

First create a local signed certificate (the CA stays on your machine):

```sh
go run ./examples/certsign -dir certs/signed-demo
go run . rest serve --addr :18443 --cert-dir certs/signed-demo \
  --strict-tls13 --no-sign
```

In another terminal, run the pinned local workerd version from this example:

```sh
npx --yes workerd@1.20261203.1 serve deploy/workerd/config.capnp pqOriginDemo
curl http://127.0.0.1:18080/pqinfo
curl -i 'http://127.0.0.1:18080/pqinfo?require-pq=1'
```

On the workerd version tested here, the Go origin reported `X25519`; the
first request returned that measured group and the gated request returned
502. This is a **classical key exchange** on the local workerd-to-Go hop.
The client-to-workerd demo socket is plain HTTP, so it has no TLS or PQ claim.
The CA is embedded from the ignored `certs/signed-demo/ca.crt` file and the
origin hostname is validated as `localhost`.

For a hosted Cloudflare zone, [Cloudflare documents automatic key exchange
selection for origins](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/).
That setting can affect Workers' outbound `fetch()` connections in the zone;
it does not turn a local workerd result into evidence about a hosted zone.
Probe each edge separately and observe the group at the Go origin. A Worker
response header is evidence only for the origin connection that generated it.
Use Full (strict) origin TLS and a certificate trusted for the actual origin
name. A Worker is JavaScript running in workerd, not a Go standard-library
crypto runtime.

The local `ExternalServer` binding follows [workerd's recommended private
origin pattern](https://github.com/cloudflare/workerd/discussions/1523).
