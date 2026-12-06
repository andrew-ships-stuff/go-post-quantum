# Kubernetes and Helm

`deploy/helm/gopq` deploys the existing `gopq` binary as a REST or gRPC TLS
service. The chart requires a preexisting Secret with `server.crt` and
`server.key`; it never generates keys in the image or Helm release. The
certificate should have the Service DNS name in its SAN. For production,
provision it through your normal certificate process and trust its issuer on
clients. The local commands below use a demo certificate only.

```sh
make docker-build
kind load docker-image gopq:local
kubectl create namespace gopq-demo
kubectl -n gopq-demo create secret generic gopq-demo-tls \
  --from-file=server.crt=certs/server.crt \
  --from-file=server.key=certs/server.key
make helm-lint
helm upgrade --install demo deploy/helm/gopq -n gopq-demo \
  -f deploy/helm/gopq/values-example.yaml
kubectl -n gopq-demo rollout status deployment/demo-gopq
kubectl -n gopq-demo port-forward service/demo-gopq 8443:8443
```

Create the local `certs/server.crt` and `server.key` first with
`go run . rest serve --cert-dir certs` and stop that process after bootstrap.
This demo certificate contains `localhost`, so the port-forward client can
validate it when `server.crt` is trusted. Kubernetes Service DNS requires a
separately issued certificate with that DNS SAN.

In another terminal, inspect the handshake:

```sh
go run . check localhost:8443 --insecure --require-pq
```

`--insecure` is appropriate only for the local self-signed demo. The chart's
readiness probe uses the same local handshake with `--require-pq`: a Ready Pod
has negotiated a recognized PQ group with its own Go client. This is evidence
for that path only. External clients, ingress controllers, and service meshes
may negotiate a different group or terminate TLS before the Pod; probe each
edge separately. Kubernetes and Helm themselves provide no PQ guarantee.

Set `mode: grpc` and `service.port: 9443` to deploy the gRPC Greeter instead.
The chart does not enable ML-DSA request authentication. REST runs with
`--no-sign` because the mounted Secret is read-only and the CLI otherwise
generates a signing key. TLS uses classical X.509 certificate identity; the
chart's PQ claim concerns key exchange only.

The pod runs without root, drops Linux capabilities, and mounts the Secret
read-only. Give the image a registry tag in `image.repository` and `image.tag`
for clusters outside the local kind setup.
