import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createOutput } from '../lib/output.mjs'

const sample = {
  name: 'example', version: '1.2.3', direct: true, kind: 'vulnerability',
  source: 'npm', severity: 'critical', message: 'Test advisory'
}

function capture(t) {
  const stdout = []
  const stderr = []
  t.mock.method(console, 'log', text => stdout.push(text))
  t.mock.method(console, 'error', text => stderr.push(text))
  return { stdout, stderr }
}

test('human output preserves the diagnostic format and suggests fixes for blocking findings', t => {
  const { stdout, stderr } = capture(t)
  const output = createOutput({ color: 'never' })
  assert.equal(output.report([{ ...sample, direct: false, severity: 'high' }], 'critical'), false)
  assert.equal(output.report([sample], 'critical'), true)
  output.finish(1)
  assert.equal(stderr[0], 'WARN [npm] example@1.2.3 (transitive) high Test advisory')
  assert.equal(stderr[1], 'BLOCK [npm] example@1.2.3 (direct) critical Test advisory')
  assert.match(stderr[2], /patched version/)
  assert.deepEqual(stdout, [])
})

test('JSON defers all diagnostics and accumulates decisions across batches', t => {
  const { stdout, stderr } = capture(t)
  const output = createOutput({ json: true, command: 'install', color: 'always' })
  output.log('progress')
  const reputation = { ...sample, kind: 'reputation' }
  assert.equal(output.report([reputation], 'low'), false)
  assert.equal(output.report([{ ...reputation, severity: 'info' }], 'info', true), false)
  assert.equal(output.report([{ ...reputation, severity: 'moderate' }], 'critical', true), true)
  assert.deepEqual(stdout, [])
  output.finish(1, { checked: 3 })
  assert.deepEqual(stderr, [])
  assert.equal(stdout.length, 1)
  const report = JSON.parse(stdout[0])
  assert.equal(report.command, 'install')
  assert.equal(report.status, 'blocked')
  assert.equal(report.exitCode, 1)
  assert.equal(report.checked, 3)
  assert.deepEqual(report.findings.map(f => f.decision), ['warn', 'info', 'block'])
  assert.match(report.findings[2].nextStep, /publisher/)
})

test('JSON includes a status and exit code for clean scans and operational errors', t => {
  const { stdout, stderr } = capture(t)
  createOutput({ json: true }).finish(0)
  createOutput({ json: true }).finish(2, { error: new Error('unavailable') })
  assert.deepEqual(JSON.parse(stdout[0]), { command: 'scan', status: 'passed', exitCode: 0, findings: [] })
  assert.deepEqual(JSON.parse(stdout[1]), {
    command: 'scan', status: 'error', exitCode: 2, findings: [], error: 'unavailable'
  })
  assert.deepEqual(stderr, [])
})

test('unknown severity, typos, malware and scripts block regardless of threshold', () => {
  const output = createOutput({ json: true })
  assert.equal(output.report([{ ...sample, severity: 'unknown' }], 'critical'), true)
  for (const kind of ['typo', 'malware', 'script']) {
    assert.equal(output.report([{ ...sample, severity: 'low', kind }], 'critical'), true)
  }
})

test('diagnostics, logs and errors strip terminal escapes and misleading control characters', t => {
  const { stdout, stderr } = capture(t)
  const text = '\u202e\x1b[31mmessage\x1b[0m\x00\r\u2028'
  const output = createOutput({ color: 'never' })
  output.report([{ ...sample, message: text + '\n', severity: 'high' }], 'critical')
  output.log(text)
  output.finish(2, { error: text })
  assert.match(stderr[1], /^npxs: /)
  for (const line of [...stderr, ...stdout]) {
    assert.doesNotMatch(line, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]|\[31m/gu)
    assert.match(line, /message/)
  }
})

test('NO_COLOR takes precedence over explicitly enabled colors', t => {
  const { stderr } = capture(t)
  const previous = process.env.NO_COLOR
  t.after(() => {
    if (previous === undefined) delete process.env.NO_COLOR
    else process.env.NO_COLOR = previous
  })
  delete process.env.NO_COLOR
  createOutput({ color: 'always' }).report([sample], 'critical')
  assert.match(stderr[0], /^\x1b\[1;31mBLOCK\x1b\[0m/)
  process.env.NO_COLOR = '1'
  createOutput({ color: 'always' }).report([sample], 'critical')
  assert.match(stderr[2], /^BLOCK /)
  assert.doesNotMatch(stderr[2], /\x1b/)
})
