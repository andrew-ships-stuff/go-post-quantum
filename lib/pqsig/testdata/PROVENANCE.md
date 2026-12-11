# Test vector provenance — ACVP ML-DSA known-answer tests

`acvp-sigver.json` is a trimmed subset of NIST's ACVP (Automated
Cryptographic Validation Program) test vectors for ML-DSA signature
verification (FIPS 204):

- Upstream source: [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server),
  sample validation run `vsId 42` (`isSample: true`), mode `sigVer`,
  revision FIPS204.
- Retrieved from the [`json-copy/`](https://github.com/mjosaarinen/py-acvp-pqc/tree/main/json-copy)
  directory of [mjosaarinen/py-acvp-pqc](https://github.com/mjosaarinen/py-acvp-pqc),
  which is released under **The Unlicense** (public-domain dedication,
  © 2024 Markku-Juhani O. Saarinen). The upstream ACVP-Server repository
  carries no root LICENSE file; the vectors are NIST ACVP sample test data.
- Field values (`pk`, `message`, `context`, `signature`) are copied verbatim as
  uppercase hex; only the JSON wrapper was re-shaped for this repo's tests.

The file contains **public material only** — verification keys, messages,
contexts, and signatures. No private key material appears anywhere in it.

## Trim and scope notes

- From the `sigVer` test groups with `signatureInterface: external` and
  `preHash: pure` — plain FIPS 204 ML-DSA message verification bound to an
  explicit context string — for all three parameter sets (ML-DSA-44/65/87):
  every expected-pass test plus the first 3 expected-fail tests per group,
  18 tests total (6 per set). The `passed` field is ACVP's own expected
  verdict; the test asserts this package's `Verify` agrees with it in both
  directions. Each vector's `context` is the ML-DSA context string (hex) and
  is passed through to `mldsa.Options.Context`.
- **Excluded**: the `preHash` groups (HashML-DSA), which Go's `crypto/mldsa`
  does not implement and RFC 9881 additionally bars from PKIX (this repository
  targets ML-DSA X.509 support); and the `signatureInterface: internal`
  groups (with and without `externalMu`), whose expected-pass vectors did not
  reproduce under Go's `crypto/mldsa` message verification during selection.
- The `keyGen`/`sigGen` directories are excluded entirely: their inputs
  contain private key material, and this repository's policy is to vendor
  public test data only.

`acvp_kat_test.go` consumes this file; see its header for what each check
proves.
