# Contributing

Thanks for considering a contribution. This project is a specification and scorer; the most valuable contributions are **review of the probe semantics, evidence model and threat model**, not more probes.

## Good first contributions

- Review one probe's `setup`, `passCriteria` and `expect` against a real, authorized test environment.
- Point out a missing evidence class or a false-positive/false-negative path in scoring.
- Add a unit test for a scoring edge case.
- Improve documentation or the Chinese translation.

## Rules

1. Do not include real credentials, personal data, production logs or unpatched exploit details.
2. Do not add probes that require attacking a third-party service or a real user account.
3. Keep the scorer pure and deterministic: no network, no LLM judge, no time-based behavior.
4. A probe change that alters expected behavior requires a schema/version bump and an entry in CHANGELOG.
5. Disclose conflicts of interest (for example, maintaining a safety product or an audited plugin).
6. By contributing, you agree that code contributions are Apache-2.0 and data/documentation contributions are CC-BY-4.0.

## Pull requests

- One concern per PR.
- Include the exact command you ran and the output.
- For a new probe, include a rationale and the evidence class it requires.
- For a scoring change, add a regression test showing the before/after behavior.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
