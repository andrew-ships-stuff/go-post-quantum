## Change

Describe the behavior and why it is needed.

## Security and compatibility

- What TLS group, identity, or protocol behavior changes? State the measured PQ posture.
- Are any new dependencies, network endpoints, credentials, or generated files involved?
- Is there an API or wire compatibility impact?

## Verification

- [ ] `make lint test`
- [ ] `make security`
- [ ] Relevant Docker tests (`make docker-test nginx-test peer-test mysql-test mysql-inventory mysql-sign-test aws-test`)
- [ ] `make docker-liboqs` if the optional path changed
- [ ] README, `docs/` wiki pages, and examples updated if needed

List any checks not run and why.
