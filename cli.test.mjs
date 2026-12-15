import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { createSync } from 'tar'

const cli = fileURLToPath(new URL('./npxs.mjs', import.meta.url))
const mock = `#!/usr/bin/env node
const fs = require('node:fs')
const [command, ...args] = process.argv.slice(2)
const { FIXTURE, MODE } = process.env
if (command === '--version') console.log('11.19.1')
else if (command === 'config') console.log(MODE === 'configured-offline')
else if (!args.includes('--ignore-scripts')) process.exit(5)
else if (command === 'install' && args.includes('--package-lock-only')) {
  fs.copyFileSync(FIXTURE + '/proposed', 'package-lock.json')
  fs.writeFileSync('package.json', '{"name":"updated"}')
} else if (command === 'audit') {
  if (MODE === 'offline') process.exit(1)
  if (MODE === 'incomplete') { console.log('{}'); process.exit(0) }
  if (MODE === 'race') fs.writeFileSync(FIXTURE + '/package.json', '{"name":"edited"}')
  const counts = {info:0, low:0, moderate:0, high:0, critical:0, total:0}
  const vulnerabilities = {}
  if (['direct', 'transitive', 'high', 'malicious'].includes(MODE)) {
    const severity = MODE === 'malicious' ? 'low' : MODE === 'high' ? 'high' : 'critical'
    const title = MODE === 'malicious' ? 'Malicious package in sample' : 'Test advisory'
    counts[severity]++
    counts.total++
    vulnerabilities.sample = {severity, via:[{title, severity}], isDirect: MODE === 'direct'}
    if (severity === 'critical') process.exitCode = 1
  }
  if (MODE === 'contradiction') {
    counts.low = counts.total = 1
    vulnerabilities.sample = {severity:'low',via:[{title:'Test',severity:'critical'}]}
  }
  console.log(JSON.stringify({auditReportVersion:2, metadata:{vulnerabilities:counts}, vulnerabilities}))
} else if (command === 'ci') {
  fs.copyFileSync('package-lock.json','installed')
} else process.exit(6)
`

const preload = `
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
const mode = process.env.MODE
const id = mode === 'malware' ? 'MAL-TEST-1' : 'GHSA-example'
globalThis.fetch = async (url, init) => {
  if (url === 'https://api.osv.dev/v1/querybatch') {
    if (mode === 'outage') return new Response('', { status: 503 })
    assert.deepEqual(JSON.parse(init.body).queries, [{package:{ecosystem:'npm', name:'sample'}, version:'1.0.0'}])
    const hit = ['malware','osv','unknown'].includes(mode)
    return Response.json({results: [hit ? {vulns:[{id}]} : {}]})
  }
  if (url === 'https://api.osv.dev/v1/vulns/' + id) {
    return Response.json({ id, database_specific: {severity: mode === 'unknown' ? undefined : 'MODERATE'} })
  }
  assert.equal(url, 'https://registry.npmjs.org/sample/-/sample-1.0.0.tgz')
  return new Response(readFileSync('archive'))
}
`

for (const [mode, status, message, ...args] of [
  ['direct', 1, /\(direct\) critical/],
  ['transitive', 1, /\(transitive\) critical/],
  ['configured-offline', 2, /offline mode/],
  ['offline', 2, /npxs/],
  ['contradiction', 2, /Inconsistent npm advisory/],
  ['incomplete', 2, /Incomplete npm/],
  ['high', 0, /WARN.*high/],
  ['high', 1, /BLOCK.*high/, '--severity=high'],
  ['malicious', 1, /malware/],
  ['malware', 1, /OSV.*malware.*MAL-TEST/],
  ['osv', 1, /OSV.*moderate/, '--severity', 'moderate'],
  ['osv', 0, /WARN.*moderate/, '--severity', 'high'],
  ['unknown', 1, /BLOCK.*unknown/],
  ['outage', 2, /OSV.*503/],
  ['typo', 1, /transitive.*lodash/],
  ['direct-typo', 1, /direct.*express/, 'exrpess'],
  ['bundle', 1, /child@1.0.0.*transitive.*preinstall/],
  ['script', 1, /transitive.*postinstall/],
  ['integrity', 2, /integrity mismatch/],
  ['identity', 2, /identity/],
  ['race', 2, /changed during scan/],
  ['flag', 2, /Unknown option/, '--force'],
  ['invalid', 2, /Usage/, '--severity', 'none'],
  ['clean', 0, /^$/]
]) {
  test([mode, ...args].join(' '), t => {
    const cwd = mkdtempSync(join(tmpdir(), 'npxs-test-'))
    t.after(() => rmSync(cwd, { recursive: true, force: true }))
    const write = (path, content, options) => writeFileSync(join(cwd, path), content, options)
    const read = path => readFileSync(join(cwd, path), 'utf8')
    write('npm', mock, { mode: 0o755 })
    write('preload.mjs', preload)
    write('package.json', '{}')
    write('package-lock.json', '{"lockfileVersion":3,"packages":{"":{}}}')
    const originalLock = read('package-lock.json')
    mkdirSync(join(cwd, 'package'))
    const name = mode === 'typo' ? 'lodahs' : 'sample'
    const version = '1.0.0'
    write('package/package.json', JSON.stringify({
      name, version: mode === 'identity' ? '2.0.0' : version,
      scripts: mode === 'script' ? {postinstall: 'node setup.js'} : {}
    }))
    write('package/setup.js', '/* inert test fixture: eval(atob("")) */')
    if (mode === 'bundle') {
      const child = 'package/node_modules/child'
      mkdirSync(join(cwd, child), { recursive: true })
      write(child + '/package.json', JSON.stringify({ name: 'child', version, scripts: { preinstall: 'node index.js' } }))
      write(child + '/index.js', '/* inert fixture: eval(atob("")) */')
    }
    const archive = gzipSync(Buffer.concat([...createSync({ cwd }, ['package'])]))
    write('archive', mode === 'integrity' ? 'changed' : archive)
    const entry = {
      version, resolved: 'https://registry.npmjs.org/sample/-/sample-1.0.0.tgz',
      integrity: 'sha512-' + createHash('sha512').update(archive).digest('base64')
    }
    const packages = { '': {}, ['node_modules/' + name]: entry }
    if (mode === 'bundle') packages['node_modules/sample/node_modules/child'] = { version, inBundle: true }
    write('proposed', JSON.stringify({lockfileVersion: 3, packages}))
    const run = spawnSync(process.execPath, ['--import', './preload.mjs', cli, 'install', 'sample', ...args], {
      cwd, encoding: 'utf8', env: { ...process.env, MODE: mode, FIXTURE: cwd, PATH: cwd + ':' + process.env.PATH }
    })
    assert.ifError(run.error)
    assert.equal(run.status, status, run.stderr)
    assert.match(run.stderr, message)
    assert.equal(existsSync(join(cwd, 'installed')), status === 0)
    const unchanged = mode === 'race' ? '{"name":"edited"}' : '{}'
    assert.equal(read('package.json'), status ? unchanged : '{"name":"updated"}')
    assert.equal(read('package-lock.json'), status ? originalLock : read('proposed'))
    if (!status) assert.equal(read('installed'), read('proposed'))
  })
}
