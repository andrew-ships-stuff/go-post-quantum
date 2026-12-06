# Security policy

## Reporting a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/andrew-ships-stuff/go-post-quantum/security/advisories/new)
instead of a public issue. Include the affected version or commit, a minimal
reproducer, expected and observed behavior, and the practical impact. Please
do not include real credentials or private keys. Maintainers will coordinate
triage and disclosure through the private advisory.

## Supported versions

The latest `master` branch is supported. This project has no released stable
version yet.

## Scope and limitations

This project is a set of educational examples and importable building blocks.
The default Go TLS demos use hybrid post-quantum key exchange; their X.509
certificates use classical ECDSA. `pqchan` uses explicit ML-DSA peer trust or
TOFU and is not a replacement for a production PKI. The Floci AWS emulator
uses HTTP locally and provides no post-quantum TLS. Optional liboqs TCP KEM
examples demonstrate key encapsulation without peer authentication.
