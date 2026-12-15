import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('./npxs.mjs', import.meta.url))
const mock = `#!/usr/bin/env node
const fs = require('node:fs')
const [command, ...args] = process.argv.slice(2)
const mode = process.env.MODE
if (command === '--version') console.log('11.19.1')
else if (!args.includes('--ignore-scripts')) process.exit(5)
else if (command === 'install' && args.includes('--package-lock-only')) {
  fs.writeFileSync('package-lock.json', JSON.stringify({packages: {'': {}}}))
  fs.writeFileSync('package.json', '{"name":"updated"}')
} else if (command === 'audit') {
  if (mode === 'offline') process.exit(1)
  if (mode === 'incomplete') { console.log('{}'); process.exit(0) }
  const critical = Number(mode === 'direct' || mode === 'transitive')
  console.log(JSON.stringify({
    auditReportVersion: 2, metadata: {vulnerabilities: {critical}},
    vulnerabilities: {sample: {severity: critical ? 'critical' : 'high', isDirect: mode === 'direct'}}
  }))
  process.exitCode = critical
} else if (command === 'ci') {
  fs.writeFileSync('installed', fs.readFileSync('package-lock.json'))
} else process.exit(6)
`

for (const [mode, status] of Object.entries({
  direct: 1, transitive: 1, offline: 2, incomplete: 2, high: 0, flag: 2
})) {
  test(mode, t => {
    const cwd = mkdtempSync(join(tmpdir(), 'npxs-test-'))
    t.after(() => rmSync(cwd, { recursive: true, force: true }))
    writeFileSync(join(cwd, 'npm'), mock, { mode: 0o755 })
    writeFileSync(join(cwd, 'package.json'), '{}')
    const run = spawnSync(process.execPath, [cli, 'install', mode === 'flag' ? '--force' : 'sample'], {
      cwd, encoding: 'utf8', env: { ...process.env, MODE: mode, PATH: cwd + ':' + process.env.PATH }
    })
    if (run.status !== status) console.log(run)
    assert.equal(run.status, status, run.stderr)
    assert.equal(existsSync(join(cwd, 'installed')), status === 0)
    assert.equal(existsSync(join(cwd, 'package-lock.json')), status === 0)
    assert.equal(readFileSync(join(cwd, 'package.json'), 'utf8'), status ? '{}' : '{"name":"updated"}')
    if (status === 1) assert.ok(run.stderr.includes('(' + mode + ')'))
    if (!status) assert.deepEqual(readFileSync(join(cwd, 'installed')), readFileSync(join(cwd, 'package-lock.json')))
  })
}
