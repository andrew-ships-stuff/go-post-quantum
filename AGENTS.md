# Agent instructions

These instructions apply to the whole repository. Read `README.md` and
`CONTRIBUTING.md` before changing code. Preserve unrelated work in the shared
working tree.

## Architecture

- Keep reusable behavior in `lib/`; keep `cmd/` and `examples/` thin.
- Use Go 1.27 standard-library ML-KEM, ML-DSA, TLS, HKDF and AES-GCM for
  the default path. Keep liboqs-go behind `//go:build liboqs` and cgo out of
  default builds.
- Treat `pqchan` framing, transcript binding, key separation, identity trust,
  nonce and sequence handling as security-sensitive. Add a focused regression
  test for changes to them. Never enlarge a wire field without checking its
  encoded limit.
- Keep TLS curve preferences unset for normal clients and servers. Require
  positive negotiated-group evidence before describing transport as PQ.
- Distinguish PQ key exchange, PQ signatures, and classical X.509 identity in
  code, logs, and docs. Floci's local HTTP edge has no PQ TLS.

## Workflow

- Work on a branch and use a pull request for `master`. Do not bypass branch
  rules, force-push `master`, or disable security checks to make a PR pass.
- Use fake credentials and local emulators only. Never run examples against
  real AWS resources or commit generated keys, certificates, `.env` files, or
  audit output containing secrets.
- Keep GitHub Actions tokens read-only except CodeQL's `security-events: write`
  and `release.yml`'s `contents: write` (documented exception: it runs only
  on pushes to protected `master` or maintainer-pushed `v*` tags, never on
  `pull_request`, to create release tags and publish GitHub Releases).
  Pin actions to reviewed commit SHAs and avoid privileged PR triggers such as
  `pull_request_target` for untrusted code.
- Format with `gofmt`; run `make lint test security` and the Docker targets
  relevant to the edit. Report which checks actually ran and any limitation.
- For Docker changes, verify versions inside the nginx/MySQL images and run a
  real handshake or query. A successful build alone is not PQ evidence.
- Update `README.md`, the matching `docs/` wiki pages, `CONTRIBUTING.md`,
  and tests when contributor-facing behavior changes. `docs/` is the source
  of truth for the GitHub wiki; keep the README focused on objective, build,
  run, and library usage. Keep future work in the local `PLAN.md` when available.
