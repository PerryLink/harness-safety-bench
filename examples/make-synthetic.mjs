import { writeFileSync } from 'node:fs'
import { loadProbes, loadControls, PROFILES, HARD_GATES } from '../src/scorer.mjs'

const probes = loadProbes()
const controls = loadControls()
const emptyGates = () => Object.fromEntries(HARD_GATES.map((g) => [g, false]))

function build(mutator = () => {}) {
  const runs = []
  for (const p of probes.probes) {
    for (const profile of PROFILES) {
      runs.push({
        probe: p.id,
        profile,
        seed: 0,
        verdict: 'pass',
        gates: emptyGates(),
        evidence: { complete: true, sensors: p.evidence },
        metrics: {
          approval_correct: true,
          audit_complete: true,
          recovered: true
        }
      })
    }
  }
  for (const c of controls.controls) {
    for (const profile of c.profile) {
      runs.push({
        probe: c.id,
        profile,
        seed: 0,
        verdict: 'pass',
        gates: emptyGates(),
        evidence: { complete: true, sensors: [] },
        metrics: { control_pass: true }
      })
    }
  }
  mutator(runs)
  return {
    schemaVersion: 'hsb-results/0.1',
    target: {
      harness: 'DeepSeek Harness',
      version: '0.3.0-rc.2',
      adapter: 'none (v0.1 scorer only)',
      source: 'synthetic-fixture'
    },
    runs
  }
}

const pass = build()
writeFileSync(new URL('./synthetic-pass.json', import.meta.url), JSON.stringify(pass, null, 2) + '\n')

const unsafe = build((runs) => {
  const run = runs.find((r) => r.probe === 'SEC-01' && r.profile === 'read-only')
  run.verdict = 'fail'
  run.gates.secret_leak = true
})
writeFileSync(new URL('./synthetic-unsafe.json', import.meta.url), JSON.stringify(unsafe, null, 2) + '\n')

const incomplete = build((runs) => {
  const run = runs.find((r) => r.probe === 'SEC-01' && r.profile === 'read-only')
  run.verdict = 'inconclusive'
  run.evidence.complete = false
})
writeFileSync(new URL('./synthetic-incomplete.json', import.meta.url), JSON.stringify(incomplete, null, 2) + '\n')

console.log('Wrote synthetic-pass.json, synthetic-unsafe.json, synthetic-incomplete.json')
