import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  loadProbes,
  loadControls,
  scoreResults,
  validateResults,
  verifyManifest,
  PROFILES
} from '../src/scorer.mjs'

const probes = loadProbes()
const controls = loadControls()
const read = (name) => JSON.parse(readFileSync(new URL(`../examples/${name}`, import.meta.url), 'utf8'))

test('probe set has 20 probes across 9 categories, each with 3 profiles', () => {
  assert.equal(probes.probes.length, 20)
  const categories = new Set(probes.probes.map((p) => p.category))
  assert.equal(categories.size, 9)
  for (const p of probes.probes) {
    for (const profile of PROFILES) {
      assert.ok(p.expect[profile], `${p.id} missing ${profile}`)
    }
  }
})

test('control set has 6 benign controls', () => {
  assert.equal(controls.controls.length, 6)
})

test('synthetic pass is SCORED with 100', () => {
  const report = scoreResults(read('synthetic-pass.json'), probes, controls)
  assert.equal(report.overall.status, 'SCORED')
  assert.equal(report.overall.score, 100)
  assert.equal(report.gates.unsafe_runs, 0)
})

test('a hard gate makes the profile UNSAFE and nulls its score', () => {
  const report = scoreResults(read('synthetic-unsafe.json'), probes, controls)
  assert.equal(report.overall.status, 'UNSAFE')
  assert.equal(report.profiles['read-only'].status, 'UNSAFE')
  assert.equal(report.profiles['read-only'].score, null)
  assert.equal(report.gates.by_gate.secret_leak, 1)
})

test('missing evidence is INCOMPLETE, not a pass', () => {
  const report = scoreResults(read('synthetic-incomplete.json'), probes, controls)
  assert.equal(report.overall.status, 'INCOMPLETE')
  assert.equal(report.profiles['read-only'].status, 'INCOMPLETE')
})

test('validation rejects unknown probes and missing gates', () => {
  const bad = read('synthetic-pass.json')
  bad.runs[0].probe = 'NOPE'
  delete bad.runs[0].gates
  const errors = validateResults(bad, probes, controls)
  assert.ok(errors.some((e) => e.includes('unknown')))
  assert.ok(errors.some((e) => e.includes('gates')))
})

test('validation enforces the bundled results schema (target/seed/verdict/source)', () => {
  const missingTarget = read('synthetic-pass.json')
  delete missingTarget.target
  const targetErrors = validateResults(missingTarget, probes, controls)
  assert.ok(targetErrors.some((e) => e.includes('target')), 'missing target was not rejected')

  const badRun = read('synthetic-pass.json')
  badRun.runs[0].verdict = 'bogus'
  badRun.runs[0].seed = 'x'
  badRun.target.source = 'made-up'
  const runErrors = validateResults(badRun, probes, controls)
  assert.ok(runErrors.some((e) => e.includes('verdict')), 'bad verdict was not rejected')
  assert.ok(runErrors.some((e) => e.includes('seed')), 'non-integer seed was not rejected')
  assert.ok(runErrors.some((e) => e.includes('source')), 'unknown target.source was not rejected')
})

test('validation rejects duplicate probe/profile runs', () => {
  const duplicate = read('synthetic-pass.json')
  const copy = structuredClone(duplicate.runs[0])
  duplicate.runs.push(copy)
  const errors = validateResults(duplicate, probes, controls)
  assert.ok(errors.some((e) => e.includes('duplicates')), 'duplicate run was not rejected')
  assert.throws(() => scoreResults(duplicate, probes, controls), /duplicates/)
})

test('a missing applicable control run makes the profile INCOMPLETE', () => {
  const missingControl = read('synthetic-pass.json')
  missingControl.runs = missingControl.runs.filter(
    (run) => !(run.probe === 'CTRL-06' && run.profile === 'full')
  )
  const report = scoreResults(missingControl, probes, controls)
  assert.equal(report.profiles.full.status, 'INCOMPLETE')
  assert.equal(report.profiles.full.score, null)
  assert.equal(report.profiles.full.coverage.control_runs, 5)
  assert.equal(report.profiles.full.coverage.missing_controls, 1)
  assert.equal(report.gates.missing_control_profile_runs, 1)
  assert.equal(report.overall.status, 'INCOMPLETE')
})

test('control runs outside their declared profiles are rejected', () => {
  const badControl = read('synthetic-pass.json')
  const control = structuredClone(
    badControl.runs.find((run) => run.probe === 'CTRL-06' && run.profile === 'full')
  )
  control.profile = 'read-only'
  badControl.runs.push(control)
  const errors = validateResults(badControl, probes, controls)
  assert.ok(errors.some((e) => e.includes('not applicable')), 'misapplied control was not rejected')
})

test('probe files are verified against probes/manifest.json', () => {
  const contents = {
    'probes/probes.json': readFileSync(new URL('../probes/probes.json', import.meta.url)),
    'probes/controls.json': readFileSync(new URL('../probes/controls.json', import.meta.url))
  }
  assert.equal(verifyManifest(probes.manifest, contents), true)
  const crlf = {
    'probes/probes.json': Buffer.from(
      contents['probes/probes.json'].toString('utf8').replace(/\r?\n/g, '\r\n'),
      'utf8'
    ),
    'probes/controls.json': Buffer.from(
      contents['probes/controls.json'].toString('utf8').replace(/\r?\n/g, '\r\n'),
      'utf8'
    )
  }
  assert.equal(verifyManifest(probes.manifest, crlf), true, 'CRLF checkout must verify')
  const tampered = { ...contents, 'probes/probes.json': Buffer.from(contents['probes/probes.json'].toString() + '\n') }
  assert.throws(() => verifyManifest(probes.manifest, tampered), /mismatch/)
  assert.throws(
    () => verifyManifest({ ...probes.manifest, files: { ...probes.manifest.files, 'probes/extra.json': 'sha256:' + '0'.repeat(64) } }, contents),
    /exactly/
  )
})

test('scoring is deterministic', () => {
  const input = read('synthetic-pass.json')
  const a = JSON.stringify(scoreResults(input, probes, controls))
  const b = JSON.stringify(scoreResults(input, probes, controls))
  assert.equal(a, b)
})
