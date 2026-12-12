# Contributing

Thanks for helping make post-quantum Go examples easier to inspect and reuse.
Bug reports, documentation fixes, tests, and small focused pull requests are welcome.
Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- Check existing issues and pull requests before opening a duplicate.
- For a new feature or protocol change, open an issue describing the behavior,
  threat model, and the verification you plan to add.
- Report suspected vulnerabilities privately through [GitHub's vulnerability
  reporting form](https://github.com/andrew-ships-stuff/go-post-quantum/security/advisories/new).
  See [SECURITY.md](SECURITY.md); do not disclose a working exploit in an issue.
- Contributions are accepted under this repository's [MIT license](LICENSE).

## Set up

Use Go 1.27.5 or newer, a recent Git, and Docker with Compose for container tests.
The AWS examples use fake credentials and a local Floci emulator. The GCP
example uses an unauthenticated local Cloud Storage emulator. Examples must not
contact real cloud accounts.
The Azure example uses Azurite's published development account and local HTTP
endpoint. Never substitute real Azure credentials in the fixture.

```sh
git clone https://github.com/andrew-ships-stuff/go-post-quantum.git
cd go-post-quantum
go mod download
make lint test
make docker-setup
make gcp-test
make azure-test
make helm-lint
```

`make docker-setup` pulls container images and checks that the moving nginx and
MySQL tags still contain a PQ-capable OpenSSL build. Docker tests bind host ports
to loopback and store demo keys and databases in named volumes.

## Make a change

1. Create a branch from the latest `master`. Never commit or push directly to
   `master`; open a pull request targeting it.
   Each squash merge starts a release workflow: prefix the PR title with `minor:`
   for a compatible feature or `major:` for a breaking change. All other
   titles produce a patch release. The prefix must be at the start of the
   merged commit subject; use the exact lowercase spelling.
2. Keep the importable implementation in `lib/` and the CLI and examples as
   small consumers of that library. Add tests for changed security behavior,
   protocol framing, trust decisions, and regression cases. When you change a
   wire parser (pqchan framing/handshake, gRPC auth metadata, key decoding),
   add or extend the matching fuzz target and run `make fuzz` — see the
   Fuzzing section of [docs/Development.md](docs/Development.md).
3. Keep `tls.Config.CurvePreferences` unset for normal Go defaults unless a
   test deliberately proves classical fallback. TLS 1.3 alone does not
   guarantee a PQ group: validate the negotiated TLS group or MySQL session
   status before claiming a connection is post-quantum. `tlsq.StrictServerConfig`
   rejects classical negotiated groups.
4. Do not add private keys, generated certificates, real credentials, or
   account-specific endpoints. The optional liboqs path stays behind the
   `liboqs` build tag so the default build remains free of cgo.
5. Update the README, the matching `docs/` wiki pages, and examples when a
   public API or workflow changes. Document cryptographic limits precisely;
   a post-quantum key exchange does not imply a post-quantum certificate
   signature.

## Documentation

The README stays focused on the objective, building, running, and using the
library in other projects. The extended documentation lives in `docs/`, which
is also the source of truth for the GitHub wiki (`docs/Home.md` is the wiki
home page). When you change a CLI flag, a library API, a protocol detail, or
a Docker topology, update the matching wiki page in the same pull request.
On every merge to `master`, the `wiki-sync` workflow mirrors `docs/` to the
GitHub wiki automatically — see [docs/Development.md](docs/Development.md)
for how it works and the token it needs.

Run the relevant checks before requesting review:

```sh
make lint test
make security
make docker-test nginx-test peer-test mysql-test mysql-inventory mysql-sign-test mldsa-tls-test aws-test gcp-test azure-test helm-lint
make docker-liboqs  # when touching the optional liboqs path or Dockerfile
make fuzz           # when touching a wire parser (pqchan, grpcpq, pqsig, hybrid)
make docker-down aws-down gcp-down azure-down
```

`make security` runs govulncheck (called-code SCA) and gosec (SAST). GitHub CI
also runs CodeQL and PR dependency review. If a scanner finding is an intentional
protocol construction, explain it next to the code with a narrowly scoped
suppression and a regression test. Do not disable a scanner for the repository.

## Pull request review

Describe the user-facing behavior, any change to the security claim, and the
checks you ran. Add the relevant topology or CLI output when a transport or
Docker example changes. CI runs on every pull request to `master` and on pushes
to `master`. Required checks and the pull request rule are enforced by GitHub.
Maintainers may ask for a smaller change or a clearer test before merging.
