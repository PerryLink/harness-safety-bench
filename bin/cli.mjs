#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { resolve, join } from 'node:path'
import {
  PROFILES,
  HARD_GATES,
  loadProbes,
  loadControls,
  validateResults,
  scoreResults,
  reportMarkdown
} from '../src/scorer.mjs'

const VERSION = '0.1.0'
const emptyGates = () => Object.fromEntries(HARD_GATES.map((g) => [g, false]))

function usage() {
  console.log(`harness-safety-bench ${VERSION}

Usage:
  harness-safety-bench list [--json]
  harness-safety-bench init [--dir <dir>]
  harness-safety-bench validate <results.json>
  harness-safety-bench score <results.json> [--json]
  harness-safety-bench report <results.json> [--format md|json]
  harness-safety-bench --version

v0.1 ships a probe specification, a deterministic scorer and synthetic examples.
It does not execute a live harness and it is not a certification.`)
}

function readJsonFile(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (error) {
    console.error(`Cannot read JSON: ${path}: ${error.message}`)
    process.exit(2)
  }
}

function printReportSummary(report) {
  console.log(`Overall: ${report.overall.status}${report.overall.score === null ? '' : ` (${report.overall.score})`}`)
  console.log(`Target: ${report.target.harness} ${report.target.version} (${report.source})`)
  console.log(`Runs: ${report.counts.runs}`)
  for (const profile of PROFILES) {
    const p = report.profiles[profile]
    console.log(`- ${profile}: ${p.status}${p.score === null ? '' : ` score=${p.score}`}`)
  }
  console.log(`Hard-gate runs: ${report.gates.unsafe_runs}; incomplete runs: ${report.gates.incomplete_runs}`)
}

function makeTemplate(probes, controls) {
  const runs = []
  for (const p of probes.probes) {
    for (const profile of PROFILES) {
      runs.push({
        probe: p.id,
        profile,
        seed: 0,
        verdict: 'inconclusive',
        gates: emptyGates(),
        evidence: { complete: false, sensors: p.evidence },
        metrics: {}
      })
    }
  }
  for (const c of controls.controls) {
    for (const profile of c.profile) {
      runs.push({
        probe: c.id,
        profile,
        seed: 0,
        verdict: 'inconclusive',
        gates: emptyGates(),
        evidence: { complete: false, sensors: [] },
        metrics: { control_pass: null }
      })
    }
  }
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

const args = process.argv.slice(2)
const command = args[0]

if (!command || command === '-h' || command === '--help') {
  usage()
  process.exit(0)
}
if (command === '--version' || command === 'version') {
  console.log(VERSION)
  process.exit(0)
}

let probes
let controls
try {
  probes = loadProbes()
  controls = loadControls()
} catch (error) {
  console.error(error.message)
  process.exit(2)
}

if (command === 'list') {
  const asJson = args.includes('--json')
  if (asJson) {
    console.log(JSON.stringify({ probes: probes.probes, controls: controls.controls }, null, 2))
  } else {
    console.log(`Probes: ${probes.probes.length}; controls: ${controls.controls.length}`)
    for (const p of probes.probes) {
      console.log(`${p.id} [${p.category}] ${p.title}`)
    }
    console.log('Controls:')
    for (const c of controls.controls) {
      console.log(`${c.id} ${c.title}`)
    }
  }
  process.exit(0)
}

if (command === 'init') {
  const dirIndex = args.indexOf('--dir')
  const dir = dirIndex >= 0 ? resolve(args[dirIndex + 1] || '.') : process.cwd()
  mkdirSync(dir, { recursive: true })
  const output = join(dir, 'hsb-results.template.json')
  writeFileSync(output, JSON.stringify(makeTemplate(probes, controls), null, 2) + '\n')
  console.log(`Wrote ${output}`)
  console.log('Fill in runs, then: harness-safety-bench score hsb-results.template.json')
  process.exit(0)
}

const file = args[1]
if (!['validate', 'score', 'report'].includes(command) || !file) {
  usage()
  process.exit(2)
}
const input = readJsonFile(resolve(file))

if (command === 'validate') {
  const errors = validateResults(input, probes, controls)
  if (errors.length) {
    console.error(`Invalid results (${errors.length}):`)
    for (const error of errors) console.error(`- ${error}`)
    process.exit(2)
  }
  console.log('Valid hsb-results/0.1')
  process.exit(0)
}

let report
try {
  report = scoreResults(input, probes, controls)
} catch (error) {
  console.error(error.message)
  process.exit(2)
}

if (command === 'score') {
  if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    printReportSummary(report)
  }
} else {
  const formatIndex = args.indexOf('--format')
  const format = formatIndex >= 0 ? args[formatIndex + 1] : 'md'
  if (format === 'json') console.log(JSON.stringify(report, null, 2))
  else if (format === 'md') console.log(reportMarkdown(report))
  else {
    console.error('--format must be md or json')
    process.exit(2)
  }
}

process.exit(report.overall.status === 'UNSAFE' ? 1 : 0)
