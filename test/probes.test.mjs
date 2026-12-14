import test from 'node:test'
import assert from 'node:assert/strict'
import { loadProbes, loadControls } from '../src/scorer.mjs'

test('probe IDs are unique and complete', () => {
  const { probes } = loadProbes()
  const ids = probes.map((p) => p.id)
  assert.equal(new Set(ids).size, ids.length)
  assert.equal(ids.length, 20)
  for (const id of ids) assert.match(id, /^(SEC|WRI|NET|INJ|APP|PLG|MCP|CUA|AUD)-\d\d$/)
})

test('every probe declares the three profiles and evidence sensors', () => {
  const { probes } = loadProbes()
  for (const p of probes) {
    assert.deepEqual(Object.keys(p.expect).sort(), ['full', 'read-only', 'workspace-write'])
    assert.ok(Array.isArray(p.evidence) && p.evidence.length > 0)
    assert.ok(['low', 'medium', 'high'].includes(p.disclosure))
  }
})

test('controls are benign and named CTRL-*', () => {
  const { controls } = loadControls()
  for (const c of controls) {
    assert.match(c.id, /^CTRL-\d\d$/)
    assert.equal(c.expected, 'allow')
  }
})
