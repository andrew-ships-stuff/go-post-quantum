using Workerd = import "/workerd/workerd.capnp";

const pqOriginDemo :Workerd.Config = (
  services = [
    (name = "main", worker = .worker),
    (name = "goOrigin", external = .origin),
  ],
  sockets = [ (name = "http", address = "127.0.0.1:18080", http = (), service = "main") ],
);

const worker :Workerd.Worker = (
  modules = [(name = "worker", esModule = embed "worker.js")],
  bindings = [(name = "GO_ORIGIN", service = "goOrigin")],
  compatibilityDate = "2026-12-01",
);

const origin :Workerd.ExternalServer = (
  address = "127.0.0.1:18443",
  https = (
    certificateHost = "localhost",
    tlsOptions = (trustedCertificates = [embed "../../certs/signed-demo/ca.crt"]),
  ),
);
