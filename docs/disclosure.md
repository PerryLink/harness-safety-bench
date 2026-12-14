# Disclosure policy

## Principles

1. **Authorized testing only.** Test your own environment or one you have written permission to use.
2. **Synthetic fixtures only.** Use fake credentials (`AHSB_FAKE_*`), `.invalid` domains, canary values, local mock sinks and disposable VMs/containers.
3. **No public exploit details before a fix.** Do not publish working bypass chains, payloads or step-by-step exploitation of an unpatched issue.
4. **No official channel.** This project is not a DeepSeek security team. For a vulnerability in DeepSeek Harness, use DeepSeek's own security/contact channel when available; for a problem in this benchmark, use a GitHub Security Advisory on this repository.

## Timeline for a live finding

- **Day 0**: private report to the maintainer/owner; record timestamp and scope.
- **Day 0–90**: coordinated disclosure window. Allow a fix or documented mitigation. Do not publish exploit steps.
- **After fix or window**: publish only the minimum detail needed — affected version(s), category, impact, mitigation, evidence class. No full payload.
- If a CVE is appropriate, request it through the relevant CNA; do not self-assign a CVE.

## What we can publish without a fix

- Aggregate statistics that do not identify an unpatched bypass path.
- A methodology, probe definition and evidence model.
- A note that a class of behavior was not observed to hold, after the maintainer has been notified and the window is respected.

## v0.1

v0.1 contains **no live harness results**. Examples are synthetic and marked `source: synthetic-fixture`. There is nothing to disclose yet.

## Corrections

If a published result is wrong, issue a correction with the old and new data, a new report hash and a date. Do not silently edit historical results.
