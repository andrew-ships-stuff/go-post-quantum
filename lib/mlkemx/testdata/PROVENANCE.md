# Test vector provenance — ACVP ML-KEM known-answer tests

`acvp-kats.json` is a trimmed subset of NIST's ACVP (Automated Cryptographic
Validation Program) test vectors for ML-KEM (FIPS 203):

- Upstream source: [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server),
  sample validation run `vsId 42` (`isSample: true`), modes `keyGen` and
  `encapDecap` (encapsulation AFT groups), revision FIPS203.
- Retrieved from the [`json-copy/`](https://github.com/mjosaarinen/py-acvp-pqc/tree/main/json-copy)
  directory of [mjosaarinen/py-acvp-pqc](https://github.com/mjosaarinen/py-acvp-pqc),
  which is released under **The Unlicense** (public-domain dedication,
  © 2024 Markku-Juhani O. Saarinen). The upstream ACVP-Server repository
  carries no root LICENSE file; the vectors are NIST ACVP sample test data.
- Field values (`d`, `z`, `ek`, `m`, `c`, `k`) are copied verbatim as
  uppercase hex; only the JSON wrapper was re-shaped for this repo's tests.

## What the seeds are — and are not

The `d`/`z` values in the `keygen` entries are NIST's **published sample
seeds** for ACVP sample validation. They are fixed public test data, not
operational secrets: they protect nothing, appear identically in every
ACVP sample run, and exist precisely so independent implementations can be
checked against the same inputs. This mirrors the practice of vendoring
published RFC/standard test vectors (cf. `lib/hpke/testdata/PROVENANCE.md`).

## Trim and scope notes

- First 8 tests per parameter-set group (ML-KEM-768, ML-KEM-1024).
- **ML-KEM-512 is excluded**: Go's `crypto/mlkem` implements only the 768 and
  1024 parameter sets (NIST does not recommend level 1 for new deployments).
- The full `dk` serialization is dropped from the `keygen` entries: Go
  represents decapsulation keys as the 64-byte `d || z` seed, and `ek` is
  sufficient to verify the derivation.
- The `encapDecap` **decapsulation (VAL)** groups are excluded: their
  ciphertexts are bound to group-level keys that cannot be expressed as a
  Go `d || z` seed (`d` is not recoverable from the full serialization), and
  the keyGen and encapDecap runs use distinct key pairs even at equal `tcId`.
- The `encaps` entries feed `crypto/mlkem/mlkemtest.Encapsulate*` (the
  standard library's derandomized `Encaps_internal`, documented for
  known-answer tests only) with the vectors' fixed randomness `m`.

`acvp_kat_test.go` consumes this file; see its header for what each check
proves.
