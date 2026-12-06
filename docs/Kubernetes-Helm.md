# Kubernetes and Helm

`deploy/helm/gopq` deploys the existing `gopq` binary as a REST or gRPC TLS
service. The chart requires a preexisting Secret with `server.crt` and
`server.key`; it never generates keys in the image or Helm release. The
certificate should have the Service DNS name in its SAN. For production,
provision it through your normal certificate process and trust its issuer on
clients. The local commands below use a demo certificate only.

```sh
go run ./examples/certsign -dir certs/signed-demo \
  -dns demo-gopq.gopq-demo.svc
make docker-build
kind load docker-image gopq:local
kubectl create namespace gopq-demo
kubectl -n gopq-demo create secret generic gopq-demo-tls \
  --from-file=server.crt=certs/signed-demo/server.crt \
  --from-file=server.key=certs/signed-demo/server.key
make helm-lint
helm upgrade --install demo deploy/helm/gopq -n gopq-demo \
  -f deploy/helm/gopq/values-example.yaml
kubectl -n gopq-demo rollout status deployment/demo-gopq
kubectl -n gopq-demo port-forward service/demo-gopq 8443:8443
```

The local signer creates an ECDSA certificate by default with both `localhost`
and the Service DNS name in its SAN. It can also issue ML-DSA-65 certificates
with `-algorithm mldsa65` for Go clients that support them. Keep `ca.key` out
of the cluster. See
[Certificate Signing](Certificate-Signing.md) for the issuance and trust model.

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
generates a signing key. The default certificate is classical ECDSA X.509;
the optional ML-DSA certificate changes TLS identity signatures but does
not change the need to verify the negotiated key exchange group.

The pod runs without root, drops Linux capabilities, and mounts the Secret
read-only. Give the image a registry tag in `image.repository` and `image.tag`
for clusters outside the local kind setup.

## Pod to pod `pqchan` with explicit ML-DSA trust

The second chart, `deploy/helm/pqchan-peers`, runs a warehouse Deployment and
an orders Job in separate Pods. Each Pod has its own ML-DSA private identity
and only the other Pod's public key. The chart mounts them read-only and uses
`--trust-mode keys`, which rejects an absent or unrecognized peer key.

Generate two local identities and create two distinct Secrets:

```sh
go run . keys gen --dir keys --name warehouse --sig 65
go run . keys gen --dir keys --name orders --sig 65
kubectl -n gopq-demo create secret generic warehouse-pq-identity \
  --from-file=warehouse.sig.key=keys/warehouse.sig.key \
  --from-file=orders.peer.pub=keys/orders.sig.pub
kubectl -n gopq-demo create secret generic orders-pq-identity \
  --from-file=orders.sig.key=keys/orders.sig.key \
  --from-file=warehouse.peer.pub=keys/warehouse.sig.pub
make helm-lint
helm upgrade --install peers deploy/helm/pqchan-peers -n gopq-demo \
  -f deploy/helm/pqchan-peers/values-example.yaml
kubectl -n gopq-demo rollout status deployment/peers-warehouse
kubectl -n gopq-demo wait --for=condition=complete job/peers-orders --timeout=90s
kubectl -n gopq-demo logs job/peers-orders
```

The Job's handshake output reports hybrid X25519 plus ML-KEM-768 key
establishment, the verified ML-DSA peer identity, and AES-GCM records. Its
successful task response demonstrates a pod to pod exchange. The warehouse
TCP readiness probe proves only that the listener is open; the Job is the
cryptographic check. `pqchan` is its own authenticated protocol over TCP,
not TLS. Keep each private key in only its own Secret, rotate identities by
updating the peer public key Secret as well, and use normal Kubernetes Secret
encryption and access controls for a real cluster.
