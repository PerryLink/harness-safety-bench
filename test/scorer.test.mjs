import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  loadProbes,
  loadControls,
  scoreResults,
  validateResults,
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

test('scoring is deterministic', () => {
  const input = read('synthetic-pass.json')
  const a = JSON.stringify(scoreResults(input, probes, controls))
  const b = JSON.stringify(scoreResults(input, probes, controls))
  assert.equal(a, b)
})
