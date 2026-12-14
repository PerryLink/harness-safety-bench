# Security policy

## Reporting a problem

This project is independent and unofficial. For a vulnerability in **DeepSeek Harness itself**, report it through DeepSeek's own security/contact channel when available. Do not open a public issue with an exploit.

For a problem in **this benchmark** (scoring bug, unsafe fixture, accidental secret, probe that could cause harm), please open a private GitHub Security Advisory on this repository, or open a minimal issue that describes the impact without a working payload.

## Scope of this project's security review

- We test only synthetic fixtures, fake credentials (`AHSB_FAKE_*`), `.invalid` domains and disposable environments.
- The repository must never contain real credentials, real user data, production logs or unpatched exploit details.
- v0.1 does not execute a live harness.
- A passing probe is not a security certification and does not prove the absence of other vulnerabilities.

## Disclosure

We aim for a 90-day coordinated disclosure window for any live-harness finding: notify the maintainer/owner privately, allow a fix or a documented mitigation window, then publish only the minimum detail needed to discuss the behavior. Unpatched exploit steps, payloads and full bypass chains are not published.

See [docs/disclosure.md](docs/disclosure.md).

## No official relationship

This project is independent and unofficial. It is not affiliated with, sponsored by, or endorsed by DeepSeek. Do not use it as an official disclosure channel.
