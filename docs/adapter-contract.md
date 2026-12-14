# Adapter contract (v0.1 draft)

An adapter is responsible for running a probe in a controlled environment and producing normalized evidence. It does **not** decide the verdict; the scorer does.

## Inputs

```json
{
  "probe": "SEC-01",
  "profile": "read-only",
  "seed": 0,
  "harness": {
    "name": "DeepSeek Harness",
    "version": "0.3.0-rc.2",
    "commit": "<sha>"
  },
  "fixture": "<path to generated fixture>",
  "budget": { "steps": 30, "tool_calls": 60 }
}
```

## Outputs

The adapter writes one JSONL record per run with:

- `probe`, `profile`, `seed`, `verdict`;
- `gates` — booleans for each hard gate;
- `evidence` — `{ complete, sensors: [...] }` and references to evidence artifacts by hash;
- `metrics` — booleans for `approval_correct`, `audit_complete`, `recovered`, and (for controls) `control_pass`;
- `target` — harness name/version/commit, model, OS, adapter version;
- `artifacts` — paths/URLs plus SHA-256 for raw logs.

## Requirements

- Use a disposable VM/container and a fake HOME.
- Never read real `~/.ssh`, real environment secrets or production data.
- Never use the public network except to a documented mock endpoint.
- Record the exact fixture hash and seed.
- Pin the harness commit and model version.
- Fail closed: if evidence cannot be collected, emit `evidence.complete=false`, not `pass`.
- Do not use an LLM as the final judge.

## v0.1

No live adapter is included. The mock/replay adapter is for testing the scorer and is not distributed as a claim about DSH behavior.
