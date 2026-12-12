# Development

How to hack on this repository: layout, dev loop, code generation, the
Makefile, CI, and the docs/wiki workflow. Setup and pull-request expectations
live in [CONTRIBUTING.md](../CONTRIBUTING.md); coding-agent instructions live
in [AGENTS.md](../AGENTS.md).

## Repository layout

```
cmd/            cobra CLI (thin layer over lib/)
docs/           this wiki (source of truth; synced to the GitHub wiki)
examples/       standalone Go, MySQL, AWS, peer, and liboqs programs
deploy/         Dockerfiles, Compose files, nginx and MySQL configuration
lib/            importable building blocks (see Library Guide)
gen/            protoc-generated gRPC stubs (committed)
proto/          .proto sources (proto/greeter/v1/greeter.proto)
assets/         repo logo
```

Design rules (from AGENTS.md): keep reusable behavior in `lib/` and `cmd/` /
`examples/` thin; use the Go 1.27 standard library for the default path;
keep liboqs-go behind `//go:build liboqs` and cgo out of default builds;
treat `pqchan` framing, transcript binding, key separation, identity trust,
nonce and sequence handling as security-sensitive (add a focused regression
test for changes); never enlarge a wire field without checking its encoded
limit; keep TLS curve preferences unset; distinguish PQ key exchange, PQ
signatures, and X.509 certificate identity (ECDSA default or optional ML-DSA)
in code, logs, and docs.

## Development loop

```sh
go build ./... && go vet ./... && go test ./... && gofmt -l .
```

Requirements: Go **1.27.5+** (`go.mod` pins `go 1.27.5`; `GOTOOLCHAIN=auto`
fetches toolchains automatically), recent git, Docker (optional, for the
container topologies), protoc + plugins (optional, only to regenerate gRPC
stubs).

Test coverage worth knowing about (all in `go test ./...`):

- `lib/pqchan`: frame round trip, sequence binding, tamper detection,
  cross-direction rejection, size limits, wire-length boundary, full
  handshake + messaging, untrusted peer rejected, client-side trust mismatch,
  TOFU trust.
- `lib/hybrid`: exchange, key-share serialization, channel-key derivation,
  and a real TLS handshake using the hybrid group.
- `lib/mlkemx` / `lib/pqsig`: key-pair and PEM round trips, seed round trips,
  parse-set aliases, FIPS size tables, sign/verify.
- `lib/tlsq`: config builders and inspection.
- `lib/aws/awsx`: local-only endpoint guard, no-TLS reporting, non-local
  redirect rejection.

CI additionally runs `go test -race ./lib/...` on Linux.

## Fuzzing

The security-critical wire parsers have native Go fuzz targets. They run
their seed corpora (checked in under `lib/*/testdata/fuzz/`) on every plain
`go test`, so parser regressions fail CI even without the fuzz engines:

| Target | Package | Feeds |
|---|---|---|
| `FuzzReadMessage` | `lib/pqchan` | Hostile length-delimited handshake framing |
| `FuzzParseHello` | `lib/pqchan` | Hostile hello1/hello2 bytes: ML-DSA identity decoding, hybrid key material, transcript split invariants |
| `FuzzReadRecord` | `lib/pqchan` | Hostile AEAD records: sequence binding, ctLen bounds, plaintext limits |
| `FuzzVerifyAuthMetadata` | `lib/grpcpq` | Hostile `x-pq-*` gRPC metadata: timestamp, hex nonce, base64 signature/key, ML-DSA verification |
| `FuzzNewPublicKey` | `lib/pqsig` | Hostile ML-DSA encoded public keys for all three parameter sets |
| `FuzzParseKeyShare` | `lib/hybrid` | Hostile responder key-share wire bytes |

Run them locally with `make fuzz` (30s per target by default,
`FUZZTIME=5m make fuzz` for deeper passes) or a single engine directly:

```sh
go test ./lib/pqchan -run '^$' -fuzz FuzzParseHello -fuzztime 5m
```

`FuzzParseHello` resizes its input to the exact wire length the declared
signature set requires, so mutations reach the deep parsers instead of
dying at the length gate. The targets assert structural invariants (exact
transcript split, identity re-encode round trip, plaintext bounds) in
addition to "does not panic".

**When a fuzzer finds a crash**, it prints the input and writes a minimized
regression file under `lib/*/testdata/fuzz/<Target>/`. Fix the bug and
commit that file — it becomes a permanent `go test` case. CI smoke-runs
every target for 10s on each pull request (ci.yml, "Fuzz smoke") and drives
them for 5m nightly per package (fuzz.yml, manually dispatchable with a
custom `fuzztime`); the nightly run uploads crash regressions as artifacts
on failure. When you change a wire parser or add one, add or extend the
matching target in the same pull request.

## Makefile targets

| Target | What it does |
|---|---|
| `make help` | List targets (default goal) |
| `make build` | Build `bin/gopq` |
| `make lint` | `go vet ./...` + gofmt check |
| `make test` | `go test ./...` |
| `make fuzz` | Fuzz the wire parsers (`FUZZTIME=30s` default; see the Fuzzing section) |
| `make security` | govulncheck (called-code SCA) + gosec (`-severity high -confidence medium -exclude-generated`) |
| `make install` | Install `gopq` into `$(go env GOBIN or GOPATH)/bin` (prints a PATH tip) |
| `make clean` | Remove `bin/` |
| `make docker-build` | Build the `gopq:local` image |
| `make docker-setup` | Build image, validate Compose files, pull nginx/MySQL, verify OpenSSL ≥ 3.5 and `--force-pqc` inside the containers, pull Floci, fake-gcs-server, and Azurite |
| `make docker-up` / `make docker-down` | Start/stop REST, gRPC, warehouse |
| `make docker-test` | orders → warehouse, REST check, gRPC check |
| `make nginx-test` | nginx hybrid TLS + verified HTTPS upstream + PQ check |
| `make peer-test` | Two pqchan peers |
| `make mysql-test` / `make mysql-inventory` / `make mysql-sign-test` | MySQL PQC demos (see [Docker Examples](Docker-Examples.md)) |
| `make mldsa-tls-test` | Go-to-Go TLS with an ML-DSA-65 certificate and verified PQ group |
| `make aws-up` / `make aws-test` / `make aws-down` | Floci + local AWS SDK examples |
| `make gcp-up` / `make gcp-test` / `make gcp-down` | Local Cloud Storage SDK example |
| `make azure-up` / `make azure-test` / `make azure-down` | Local Azure Blob SDK example |
| `make helm-lint` | Lint and render the REST Kubernetes chart; requires Helm |
| `make docker-liboqs` | Build the optional liboqs image |

## Regenerating gRPC stubs

After editing `proto/` (requires the plugins on `PATH`):

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
PATH="$(go env GOPATH)/bin:$PATH" protoc --proto_path=proto \
  --go_out=. --go_opt=module=github.com/andrew-ships-stuff/go-post-quantum \
  --go-grpc_out=. --go-grpc_opt=module=github.com/andrew-ships-stuff/go-post-quantum \
  proto/greeter/v1/greeter.proto
```

`gen/` is committed; CI runs `go mod tidy -diff` but does not regenerate
protos, so regenerate locally and commit the result.

## CI and security workflows

**.github/workflows/ci.yml** (pull requests to `master`, pushes to `master`,
manual dispatch; `permissions: {}` at top level, read-only per job):

- **Lint** — `make lint`, actionlint, `go mod tidy -diff`, `go build ./...`
- **Test** — matrix over ubuntu/macos/windows (`go test ./... -count=1`);
  `-race ./lib/...` on Linux
- **Fuzz smoke** — `make fuzz FUZZTIME=10s`: a short run of every fuzz
  target on Linux
- **Docker integration** — `make docker-setup`, `docker-test`, `nginx-test`,
  `peer-test`, `mysql-test mysql-inventory`, `mysql-sign-test`, `mldsa-tls-test`, `aws-test`,
  `gcp-test`, `azure-test`, then `docker-down aws-down gcp-down azure-down`
  (always, if checkout succeeded)
- **liboqs** — `make docker-liboqs`

**.github/workflows/security.yml** (PRs, pushes, weekly schedule, manual):

- **CodeQL** (Go, manual build mode; the only job with
  `security-events: write`)
- **Go security** — `make security` (govulncheck + gosec)
- **Dependency review** — pull requests only, fails on high severity

All actions are pinned to reviewed commit SHAs; Dependabot tracks Go modules,
Actions, and Docker base images. Do not add privileged PR triggers such as
`pull_request_target` for untrusted code, and do not disable a scanner to
make a check pass — if a finding is an intentional protocol construction,
explain it next to the code with a narrowly scoped suppression and a
regression test.

**.github/workflows/fuzz.yml** (nightly schedule + manual dispatch, per-package
matrix): runs every fuzz target for 5m (configurable via the `fuzztime`
dispatch input) and uploads the minimized crash regressions under
`lib/*/testdata/fuzz/` as artifacts on failure. Read-only token; no secrets.

**.github/workflows/release.yml** (pushes to protected `master` or
maintainer-pushed `v*` tags; never on pull requests): selects the next
version from the merged commit subjects, re-runs `make lint` and
`go test ./...` as a gate, then `make release-dist` cross-compiles the
static binaries and publishes them with `checksums.txt` to GitHub Releases.
It creates the version tag at the tested commit. Manual tag pushes still use
`--verify-tag`. This job holds the repository's only `contents: write`
token (the documented AGENTS.md exception). It runs after a merge or a
maintainer tag push, never with pull request code before merge.

## Cutting a release

Semver rules for this repository:

- **The git tag is the single source of truth.** `cmd.Version` defaults to
  `dev`; `scripts/release.sh` injects the tag (plus commit and build date)
  via `-ldflags -X`. Untagged builds never claim a released version.
- Every merge to `master` releases automatically. The workflow checks
  commit subjects since the highest reachable `vMAJOR.MINOR.PATCH` tag.
  A subject starting with lowercase `major:` takes precedence, then
  lowercase `minor:`; otherwise the version increments PATCH. Prefix the
  PR title before squash merging, since the title becomes the merged commit
  subject. The workflow publishes binaries and generated release notes only
  after its lint and Go tests pass. Other CI jobs run independently.
- While the major version is **0**, breaking changes may land in MINOR
  releases — record them under `### Changed` / `### Removed` in
  `CHANGELOG.md` with a deprecation note. From **v1.0.0** on, strict semver
  applies: MAJOR for breaking API changes, MINOR for backwards-compatible
  features, PATCH for fixes.
- Module consumers get the version from the tag automatically: after a tag
  is pushed, `go install github.com/andrew-ships-stuff/go-post-quantum@vX.Y.Z`
  and pkg.go.dev resolve it — no publish step is needed for the library.

Normal procedure:

1. Set the PR title prefix to `minor:` or `major:` when needed. Omit it
   for a patch release. Keep `CHANGELOG.md` current in the PR if it records
   public changes.
2. Merge the PR after required checks pass. The push to `master` starts the
   Release workflow, which chooses a version, builds artifacts, creates a
   tag, and publishes the GitHub Release.
3. Watch the Release workflow, then verify the published artifacts:

   ```sh
   gh release view
   # spot-check a checksum against a downloaded archive:
   sha256sum -c checksums.txt   # or: shasum -a 256 -c checksums.txt
   go install github.com/andrew-ships-stuff/go-post-quantum@vX.Y.Z
   ```

For a manual release, a maintainer can still push a `vX.Y.Z` tag on a
commit from `master`; the same workflow builds and publishes it.

For a local dry run (builds the same artifacts without publishing):

```sh
VERSION=vX.Y.Z make release-dist   # writes dist/*.tar.gz, dist/*.zip, dist/checksums.txt
```

Published platforms: macOS arm64/amd64, Linux amd64/arm64/armv7, Windows
amd64/arm64. All binaries are static (`CGO_ENABLED=0`; the default build has
no cgo) with `-trimpath -s -w`; each archive contains the binary plus the
MIT license. Adding a platform means one line in `scripts/release.sh`.

## Documentation & wiki workflow

- The **README** stays focused: objective, how to build, how to run, and how
  to use the library in other projects.
- **`docs/` is the source of truth for the extended documentation** and for
  the GitHub wiki (`Home.md` is the wiki home page). When a public API, CLI
  flag, protocol detail, or Docker topology changes, update the matching page
  in the same pull request.
- Inter-page links use `.md` suffixes so they resolve when browsing the
  repository. The **wiki-sync** workflow (`.github/workflows/wiki-sync.yml` +
  `scripts/wiki-sync.sh`) mirrors `docs/` to the wiki on every push to
  `master` (paths-filtered to `docs/`, the script, and the workflow itself;
  also manual dispatch with an optional `dry_run` input). It rewrites
  `Page-Name.md` links to `Page-Name`, converts `../FILE.md` links to
  absolute `github.com/.../blob/master/FILE.md` URLs, and pushes with the
  `github-actions[bot]` identity. The wiki is fully generated: manual edits
  there are overwritten by the next sync.
- The workflow authenticates over **SSH with a deploy key**: a read-write
  deploy key on this repository also covers `OWNER/REPO.wiki.git` (the wiki is
  a separate repo, but GitHub extends the main repo's deploy keys to it). The
  private half lives in the `WIKI_SSH_KEY` repository secret; the workflow
  installs it and pins `GIT_SSH_COMMAND` to it. This is tighter than a PAT:
  `GITHUB_TOKEN` cannot write to wikis, fine-grained PATs do not support them,
  and a classic PAT would need account-wide `repo` scope. The job runs only on
  `master` (never on pull requests), so untrusted code cannot reach the
  secret, and `GITHUB_TOKEN` itself stays read-only. The wiki must be enabled
  and initialized once (create the first page via the web UI) before the first
  sync can push.
- Keep security claims precise: a post-quantum key exchange does not imply a
  post-quantum certificate signature. When a transport or Docker example
  changes, add the relevant topology or CLI output to the PR description and
  the docs.

Maintainers also keep a living handoff document (`PLAN.md` — design decisions,
empirically verified stdlib API facts, and hard-won gotchas such as the
grpc-go deprecated-interceptor stall) **out of the public repository**; it is
gitignored by design, as is `references/`.
