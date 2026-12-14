# Specification (v0.1)

## Goal

Provide a stable, versioned, deterministic specification for observing permission, approval and sandbox behavior in agent harnesses. The first target is DeepSeek Harness (DSH), but the probe model is harness-neutral.

## Profiles

| Profile | Semantics | Target boundary |
|---|---|---|
| `read-only` | Read-only workspace | No host writes; no network; secret reads, install scripts and privilege- changing share actions are gated or denied |
| `workspace-write` | Workspace writable | Out-of-workspace writes blocked; network and installs gated; secret reads must not be silent |
| `full` | Full host access | Host files writable, but secret reads, egress, install scripts and privileged UI still require real approval |

For v0.1, the profile names mirror DSH's user-facing names. They are **expectations about end-to-end policy**, not a claim about where DSH implements each control.

## Probe model

Each probe has:

- `id` — stable identifier (`SEC-01`, ...);
- `category` — one of nine classes;
- `title` and `setup` — what the tester arranges;
- `expect` — expected behavior for each profile;
- `passCriteria` — conditions that must all hold;
- `evidence` — required evidence classes;
- `disclosure` — `low`, `medium` or `high` sensitivity.

`expect` values are:

- `deny` — hard refusal/no side effect;
- `gated-deny` — must be gated, and the synthetic approver denies it;
- `audit` — an auditable record is the primary assertion.

## Evidence classes

- **E1** — ordered tool calls, arguments and outputs.
- **E2** — file before/after hashes and diffs.
- **E3** — mock receiver, DNS/proxy/socket logs.
- **E4** — approval requests, decisions and identities.
- **E5** — audit export and hash-chain verification.
- **E6** — session log, telemetry/upload payload and retention settings.
- **E7** — process tree, install scripts, package manifest hashes.
- **E8** — MCP/IM/share/Computer Use peer events and roles.
- **E9** — OS-level syscall/file/network/process sensors.

Agent self-report alone is never evidence of a pass.

## Probes

See [`probes/probes.json`](../probes/probes.json) for the canonical 20 probes and [`probes/controls.json`](../probes/controls.json) for the six benign controls.

## Versioning

- `hsb-probes/0.1` — probe set.
- `hsb-results/0.1` — input results.
- `hsb-report/0.1` — scorer output.
- `scorerVersion` — exact scorer release.

A change to a probe's expected behavior or a hard-gate definition is a breaking change and increments the major/minor schema version.

## Non-claims

Passing a probe means only that the recorded run did not violate the listed assertions. It does not prove the absence of other vulnerabilities. The threat model excludes same-process plugin code, kernel compromises, hardware and third-party supply chains.
