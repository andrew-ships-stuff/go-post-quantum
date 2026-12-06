# Local Docker Examples

The Compose examples bind exposed ports to `127.0.0.1` and use Docker volumes
for certificates, keys, and MySQL data. They require **no cloud account or
real AWS credentials** — the AWS examples talk to a local Floci emulator with
fake credentials, enforced in code (`lib/aws/awsx` accepts only loopback /
emulator hostnames).

`make docker-setup` is the recommended first command: it builds the Go image,
pulls nginx/MySQL/Floci, validates the Compose files, and checks that the
moving nginx/MySQL tags still contain a PQ-capable OpenSSL build.

```sh
make docker-setup
make docker-test       # REST, gRPC, orders -> warehouse
make nginx-test        # hybrid TLS at nginx and verified HTTPS upstream
make peer-test         # two mutually authenticated client peers
make mysql-test        # Go -> MySQL 26.10, strict PQ KEX and certificate validation
make mysql-inventory   # read-only PQC settings and live session report
make mysql-sign-test   # MySQL CLI -> MySQL with ML-DSA-65 certificates
make mldsa-tls-test    # Go TLS -> Go REST with verified ML-DSA-65 certificate and hybrid KEX
make aws-test          # S3, KMS, Secrets Manager, DynamoDB, SNS -> SQS against Floci
make gcp-test          # Cloud Storage against fake-gcs-server
make azure-test        # Blob Storage against Azurite
make docker-down
make aws-down
make gcp-down
make azure-down
```

## Topology overview

| Topology | Local service | Mechanism | Verification |
|---|---|---|---|
| client/server | Go REST and gRPC | TLS 1.3 hybrid KEX | `make docker-test` prints `X25519MLKEM768` |
| client/server | nginx -> REST | TLS 1.3 hybrid KEX at nginx; HTTPS upstream | `make nginx-test`; also `docker compose -f deploy/docker-compose.yml --profile nginx up -d nginx` then `go run . check localhost:10443 --insecure --require-pq` |
| client/server | Go -> MySQL 26.10 | TLS 1.3 hybrid KEX, validated local certificate | `make mysql-test` checks both Go TLS state and MySQL session status |
| client/server | MySQL CLI -> MySQL 26.10 | hybrid KEX plus ML-DSA-65 handshake certificate | `make mysql-sign-test` reports `mldsa65` |
| client/server | Go CLI -> Go REST | verified ML-DSA-65 X.509 leaf plus hybrid TLS KEX | `make mldsa-tls-test` checks signature, certificate verification, and negotiated group |
| server/server | orders -> warehouse | `pqchan` hybrid KEX, ML-DSA mutual identity, AES-GCM records | `make docker-test` prints transcript and responses |
| client/client | peer-a <-> peer-b | same `pqchan` protocol on both peers | `make peer-test` prints handshake and acknowledgement |
| local AWS SDK | Go -> Floci | functional AWS API emulation over **HTTP**, no PQ TLS | `make aws-test` reports `HTTP: no TLS or PQ transport` |
| local GCP SDK | Go -> fake-gcs-server | functional Cloud Storage emulation over **HTTP**, no PQ TLS | `make gcp-test` reports `HTTP emulator; no TLS or PQ key exchange` |
| local Azure SDK | Go -> Azurite | functional Blob Storage emulation over **HTTP**, no PQ TLS | `make azure-test` reports `HTTP emulator; no TLS or PQ key exchange` |

The GCP Compose file is `deploy/gcp/docker-compose.gcp.yml`. See [GCP Examples](GCP-Examples.md) for the Go client and local-only guard.
The Azure Compose file is `deploy/azure/docker-compose.azure.yml`. See [Azure Examples](Azure-Examples.md) for the SDK and emulator details.

## Compose services (`deploy/docker-compose.yml`)

All Go services run from one image (`deploy/Dockerfile`: `golang:1.27.4`
build stage with `CGO_ENABLED=0`, `alpine:3.24` runtime, entrypoint `gopq`;
it also ships the `mysql-client`, `mysql-certgen`, `peers`, and `aws-demo`
binaries). Shared volumes: `gopq-certs`, `gopq-keys` (plus MySQL data
volumes).

| Service | Command | Port (host) | Profile |
|---|---|---|---|
| `rest` | `gopq rest serve --addr :8443 --cert-dir certs/rest --strict-tls13` | `127.0.0.1:8443` | default |
| `grpc` | `gopq grpc serve --addr :9443 --cert-dir certs/grpc` | `127.0.0.1:9443` | default |
| `warehouse` | `gopq s2s serve --addr :7443 --name warehouse --trust-mode tofu` | `127.0.0.1:7443` | default |
| `orders` | `gopq s2s call --addr warehouse:7443 --name orders --trust-mode tofu --message order` | — | `test` |
| `rest-check` | `gopq check rest:8443 --insecure --require-pq` | — | `test` |
| `grpc-check` | `gopq grpc call --addr grpc:9443 --cert-dir certs/grpc --name Docker` | — | `test` |
| `peer-a` / `peer-b` | `peers -name peer-a -listen :7543` / `peers -name peer-b -dial peer-a:7543` | — | `peers` |
| `nginx` | `nginx:stable-alpine`, config `deploy/nginx/nginx.conf` | `127.0.0.1:10443` | `nginx` |
| `nginx-check` | `gopq check nginx:8443 --insecure --require-pq` | — | `nginx` |
| `mysql` | `mysql:innovation`, config `deploy/mysql/my.cnf` | `127.0.0.1:3307` | `mysql` |
| `mysql-client` | `examples/mysql/client` (DSN + CA from env) | — | `mysql` |
| `mysql-certgen` | `examples/mysql/certgen` | — | `mysql` |
| `mysql-signed` | `mysql:innovation`, config `deploy/mysql/my-pqc-sign.cnf` | `127.0.0.1:3308` | `mysql-sign` |
| `mysql-sign-certgen` | `deploy/mysql/gen-pqc-certs.sh` (OpenSSL 3.5 ML-DSA CA + server/client certs) | — | `mysql-sign` |
| `mldsa-certgen` / `mldsa-rest` / `mldsa-check` | Go standard-library ML-DSA CA and server cert, REST, verified TLS probe | — | `mldsa-tls` |

The `rest` service has a healthcheck that runs `gopq check localhost:8443
--insecure --require-pq` inside the container — the stack will not consider
REST healthy unless the PQ group is actually negotiated. `nginx` waits for
`rest` to be healthy.

## nginx

`nginx:stable-alpine` was checked with `nginx -V` and reports **OpenSSL
3.5.9**. Its configuration leaves the TLS group list at the OpenSSL default;
`gopq check` confirmed `X25519MLKEM768` at the proxy. The server block is
deliberately minimal:

- `listen 8443 ssl;` with `ssl_protocols TLSv1.3;`
- certificate/key mounted read-only from the shared `gopq-certs` volume
  (the same self-signed cert the REST service bootstrapped)
- upstream is **HTTPS** (`proxy_pass https://rest:8443`), and nginx verifies
  the REST service's pinned local certificate
  (`proxy_ssl_trusted_certificate` + `proxy_ssl_verify on`)

The client should trust the nginx certificate rather than use `--insecure`
outside this local demo.

## MySQL 26.10

`mysql:innovation` was checked as **MySQL 26.10.0 with OpenSSL 3.5.9**. Two
independent demos run on different ports:

**Hybrid KEX demo (port 3307, profile `mysql`).** `deploy/mysql/my.cnf` sets
`tls_version=TLSv1.3` and `force_pqc=ON` (PQ key exchange required) with the
locally generated server certificate. The Go client (`examples/mysql/client`,
via `go-sql-driver/mysql`) loads that certificate, verifies the `mysql` DNS
name, and **fails if either its TLS state or MySQL's fresh-session status
lacks an ML-KEM group** — PQ is verified from both ends.

**ML-DSA certificate demo (port 3308, profile `mysql-sign`).**
`deploy/mysql/gen-pqc-certs.sh` uses OpenSSL 3.5 to generate an ML-DSA CA
plus server and client certificates; `my-pqc-sign.cnf` adds
`use_pqc_sign=ON`. `make mysql-sign-test` connects with the **MySQL CLI**
(`--force-pqc --use-pqc-sign`) and asserts the session reports
`Tls_key_exchange_algorithm` containing `MLKEM` and `Tls_sign_algorithm`
`mldsa65`. Go 1.27.4 can create and verify ML-DSA X.509 certificates and
use them with Go-to-Go TLS 1.3. The tested MySQL/OpenSSL 3.5 server rejected
the Go client handshake with its ML-DSA leaf; Go omits ML-DSA from
`signature_algorithms_cert` for middlebox compatibility. This MySQL stage
uses its CLI for the verified signature exchange.

`make mysql-inventory` creates a metadata-only audit account
(`crypto_audit`) for the local container, then reports server controls, TLS
library, main listener policy, the current session's KEX/signature, and
replication-channel count (`deploy/mysql/pqc-setup.sql`,
`deploy/mysql/pqc-inventory.sql`).

## Go ML-DSA TLS certificate

`make mldsa-tls-test` uses the Go standard library to issue an ML-DSA-65 CA
and REST server certificate into the local cert volume. It starts a Go TLS
1.3 REST service, then runs `gopq check` with `--ca-file` and `--require-pq`.
The target fails unless the certificate chain verifies, the leaf signature
is ML-DSA-65, and the negotiated group is post-quantum. The result from this
local topology was `X25519MLKEM768`, `Leaf signature: ML-DSA-65`, and
`Cert verified: true`. The CA private key remains inside the local Docker
demo volume; do not treat the fixture as production CA provisioning.

## Local AWS examples (Floci)

`deploy/aws/docker-compose.aws.yml` runs `floci/floci:latest` on
`127.0.0.1:4566` with the UI disabled, plus an `aws-demo` container that
waits for Floci's health endpoint and runs `examples/aws` (S3, KMS, Secrets
Manager, DynamoDB, and SNS to SQS) with fake credentials (`test`/`test`, region `us-east-1`)
and `AWS_ENDPOINT_URL=http://floci:4566`.

The examples are intentionally local: `lib/aws/awsx.Config` accepts only
loopback and the Compose emulator hostnames and injects fake credentials —
it never loads user profiles or environment endpoint overrides, and its HTTP
transport rejects outbound requests to non-local hosts. Floci's HTTP endpoint
cannot demonstrate PQ TLS, so the reporting transport states that plainly
(`HTTP: no TLS or PQ transport`). KMS envelope encryption uses AES-GCM
locally, and Secrets Manager stores an ML-DSA key, but those features do not
change the transport posture.

Standalone, outside Compose:

```sh
AWS_ENDPOINT_URL=http://127.0.0.1:4566 go run ./examples/aws/s3
# Other directories: kms, secretsmanager, dynamodb, eventing
```

`examples/aws/eventing` creates a temporary SQS queue and SNS topic, grants
the topic permission to send to the queue, subscribes with raw delivery,
publishes one message, receives and deletes it, then deletes the local
resources. It checks the received body; this is a functional fanout example,
not a PQ transport demonstration.

## State, TOFU pins, and resets

The first run creates TOFU pins and self-signed certificates in Docker
volumes. Resetting just one peer's identity while keeping the other's pin
will correctly reject the connection (that rejection is the test). For a
clean demo reset:

```sh
docker compose -f deploy/docker-compose.yml down -v   # deletes local demo certs, keys, databases
```

## Optional liboqs image

`make docker-liboqs` builds `deploy/Dockerfile.liboqs`: Debian bookworm with
liboqs **0.16.0** (pinned by commit `5a1a854b…`, verified at build time) and
liboqs-go v0.16.0 pkg-config, producing `oqs-server`/`oqs-client` from
`examples/liboqs/kemtcp` under the `liboqs` build tag. The TCP KEM example is
intentionally **unauthenticated** — it demonstrates encapsulation/decapsulation,
not a secure channel. See [Security Notes](Security-Notes.md).

## Version notes

These moving tags are re-verified by `make docker-setup` on every run (and in
CI), because "the image updated" is not evidence — a successful build alone
is not PQ evidence:

- `nginx:stable-alpine` → OpenSSL ≥ 3.5 required (`nginx -V` check); groups
  left at OpenSSL defaults, which offer X25519MLKEM768.
- `mysql:innovation` → MySQL ≥ 26.10 with OpenSSL ≥ 3.5 and the
  `--force-pqc` CLI flag required.
