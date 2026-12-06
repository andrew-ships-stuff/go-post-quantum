# GCP Cloud Storage example

`examples/gcp/gcs` uses the official `cloud.google.com/go/storage` client to
create a bucket, write an object, and read it back. It only accepts an HTTP
endpoint on loopback or the Compose hostname `gcs`. `lib/gcp/gcs` creates an
unauthenticated client and rejects outbound requests, including redirects,
that leave those hosts. It does not load Application Default Credentials.

```sh
make gcp-test
make gcp-down
```

This starts `fake-gcs-server` on `127.0.0.1:4443`, runs the Go example, and
prints `transport: HTTP emulator; no TLS or PQ key exchange`. For an already
running emulator:

```sh
GCS_EMULATOR_URL=http://127.0.0.1:4443 go run ./examples/gcp/gcs
```

The object API behavior is representative of the Cloud Storage JSON API. The
local HTTP edge gives no transport protection. A real GCP endpoint may offer
different TLS groups, and an SDK operation alone supplies no negotiated-group
evidence. To assess an HTTPS edge, use `gopq check HOST:443 --require-pq` and
verify the intended hostname and certificate chain. PQ key exchange also
does not imply a PQ server certificate signature or PQ identity trust.

The emulator is a third-party project, not an official Google Cloud Storage
emulator. The Compose image tag moves; rerun the smoke test after image updates.

See [Docker Examples](Docker-Examples.md) for the rest of the local stack.
