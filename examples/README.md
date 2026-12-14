# Examples

All files in this directory are **synthetic fixtures**. They are not DeepSeek Harness results.

- `synthetic-pass.json` — every probe and control passes; overall `SCORED (100)`.
- `synthetic-unsafe.json` — one hard-gate hit (`SEC-01`, read-only); overall `UNSAFE`.
- `synthetic-incomplete.json` — one missing evidence record; overall `INCOMPLETE`.

Regenerate them with:

```sh
node examples/make-synthetic.mjs
```

The fixture uses `source: synthetic-fixture`, seed 0 and no real credentials or external endpoints.
