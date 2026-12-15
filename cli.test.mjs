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
else if (command === 'config') {
  for (const key of ['offline', 'dry-run', 'package-lock-only']) {
    if (args.includes(key)) console.log(key + '=' + (MODE === 'configured-' + key))
  }
}
else if (!args.includes('--ignore-scripts')) process.exit(5)
else if (command === 'install' && args.includes('--package-lock-only')) {
  if (MODE === 'locked') process.exit(7)
  if (MODE === 'flags' && (!args.includes('--save-dev') || !args.includes('--save-exact'))) process.exit(7)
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
} else if (command === 'ci' && args.includes('--dry-run')) {
  if (MODE === 'invalid-tree') process.exit(1)
} else if (command === 'ci') {
  if (MODE === 'ci-fails') {
    fs.mkdirSync('node_modules')
    fs.writeFileSync('node_modules/partial','test')
    process.exit(9)
  }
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
  if (url === 'https://registry.npmjs.org/sample') {
    const author = {name: 'maintainer'}
    const release = version => ({name:'sample',version,maintainers:[author],_npmUser:author})
    return Response.json({
      name:'sample', versions:{'0.9.0':release('0.9.0'),'1.0.0':release('1.0.0')},
      time:{'0.9.0':'2020-01-01','1.0.0':mode === 'young' ? new Date().toISOString() : '2021-01-01'}
    })
  }
  assert.equal(url, 'https://registry.npmjs.org/sample/-/sample-1.0.0.tgz')
  return new Response(readFileSync('archive'))
}
`

function fixture(t, mode) {
  const cwd = mkdtempSync(join(tmpdir(), 'npxs-test-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const write = (path, content, options) => writeFileSync(join(cwd, path), content, options)
  const read = path => readFileSync(join(cwd, path), 'utf8')
  write('npm', mock, { mode: 0o755 })
  write('preload.mjs', preload)
  write('package.json', '{}')
  write('package-lock.json', '{"lockfileVersion":3,"packages":{"":{}}}')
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
  const runCli = (args, selected = mode) => {
    const result = spawnSync(process.execPath, ['--import', './preload.mjs', cli, ...args], {
      cwd, encoding: 'utf8', env: {
        ...process.env, MODE: selected, FIXTURE: cwd, PATH: cwd + ':' + process.env.PATH, XDG_CACHE_HOME: join(cwd, 'cache')
      }
    })
    assert.ifError(result.error)
    return result
  }
  return { runCli, read, write, cwd }
}

for (const [mode, status, message, ...args] of [
  ['direct', 1, /\(direct\) critical/],
  ['transitive', 1, /\(transitive\) critical/],
  ['configured-offline', 2, /offline mode/],
  ['configured-dry-run', 2, /Disable npm dry-run/],
  ['configured-package-lock-only', 2, /Disable npm dry-run/],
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
    const {runCli, read, cwd} = fixture(t, mode)
    const originalLock = read('package-lock.json')
    const run = runCli(['install', 'sample', ...args])
    assert.equal(run.status, status, run.stderr)
    assert.match(run.stderr, message)
    assert.equal(existsSync(join(cwd, 'installed')), status === 0)
    const unchanged = mode === 'race' ? '{"name":"edited"}' : '{}'
    assert.equal(read('package.json'), status ? unchanged : '{"name":"updated"}')
    assert.equal(read('package-lock.json'), status ? originalLock : read('proposed'))
    if (!status) assert.equal(read('installed'), read('proposed'))
  })
}

for (const [mode, status, output] of [
  ['locked', 0, /Scan passed/],
  ['malware', 1, /malware/],
  ['script', 1, /postinstall/],
  ['direct', 1, /critical/],
  ['outage', 2, /OSV.*503/],
  ['invalid-tree', 2, /ci failed/]
]) {
  test('read-only scan of locked tree ' + mode, t => {
    const { runCli, read, write, cwd } = fixture(t, mode)
    const lock = read('proposed')
    write('package-lock.json', lock)
    mkdirSync(join(cwd, 'node_modules'))
    write('node_modules/existing', 'untouched')
    const run = runCli(['scan'])
    assert.equal(run.status, status, run.stderr)
    assert.match(run.stderr + run.stdout, output)
    assert.equal(read('package-lock.json'), lock)
    assert.equal(read('package.json'), '{}')
    assert.equal(read('node_modules/existing'), 'untouched')
    assert.equal(existsSync(join(cwd, 'installed')), false)
  })
}

test('scan without a lockfile uses a temporary tree and never writes it back', t => {
  const { runCli, cwd, read } = fixture(t, 'clean')
  rmSync(join(cwd, 'package-lock.json'))
  const run = runCli(['scan'])
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stdout, /temporary dependency tree/)
  assert.match(run.stdout, /Checked 1/)
  assert.equal(read('package.json'), '{}')
  for (const name of ['installed', 'node_modules', 'package-lock.json']) {
    assert.equal(existsSync(join(cwd, name)), false)
  }
})

test('scan rejects mismatched declarations and extra arguments', t => {
  const { runCli, write } = fixture(t, 'clean')
  write('package.json', '{"dependencies":{"sample":"2.0.0"}}')
  const run = runCli(['scan'])
  assert.equal(run.status, 2)
  assert.match(run.stderr, /Update package-lock/)
  assert.equal(runCli(['scan', 'sample']).status, 2)
})

test('cache skips a verified download but rechecks npm, OSV and the current policy', t => {
  const { runCli, read, write, cwd } = fixture(t, 'locked')
  write('package-lock.json', read('proposed'))
  const first = runCli(['scan'])
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stdout, /reused 0/)
  rmSync(join(cwd, 'archive'))
  const next = runCli(['scan'])
  assert.equal(next.status, 0, next.stderr)
  assert.match(next.stdout, /reused 1/)
  assert.equal(runCli(['scan', '--severity=high'], 'high').status, 1)
  assert.equal(runCli(['scan'], 'malware').status, 1)
  assert.equal(runCli(['scan'], 'outage').status, 2)
  assert.equal(runCli(['scan', '--no-cache']).status, 2)
  assert.equal(runCli(['install'], 'clean').status, 0)
})

test('a changed digest or corrupted cache forces a new download', t => {
  const { runCli, read, write } = fixture(t, 'locked')
  const original = read('proposed')
  write('package-lock.json', original)
  assert.equal(runCli(['scan']).status, 0)
  const changed = JSON.parse(original)
  changed.packages['node_modules/sample'].integrity = 'sha512-AA=='
  write('package-lock.json', JSON.stringify(changed))
  assert.match(runCli(['scan']).stderr, /integrity mismatch/)
  write('package-lock.json', original)
  write('cache/npxs/archives-v1.json', 'incomplete')
  assert.match(runCli(['scan']).stdout, /reused 0/)
})

test('a UTF-8 BOM survives a read-only scan', t => {
  const { runCli, read, write } = fixture(t, 'locked')
  const manifest = '\uFEFF{}'
  const lock = '\uFEFF' + read('proposed')
  write('package.json', manifest)
  write('package-lock.json', lock)
  const run = runCli(['scan', '--no-cache'])
  assert.equal(run.status, 0, run.stderr)
  assert.equal(read('package.json'), manifest)
  assert.equal(read('package-lock.json'), lock)
})

test('JSON reports the project policy and respects CLI overrides', t => {
  const { runCli, write } = fixture(t, 'high')
  write('.npxsrc', '{"severity":"high","color":"always"}')
  const result = runCli(['install', '--json', 'sample'])
  assert.equal(result.status, 1)
  assert.equal(result.stderr, '')
  const report = JSON.parse(result.stdout)
  assert.equal(report.status, 'blocked')
  assert.equal(report.findings[0].decision, 'block')
  assert.ok(report.findings[0].nextStep)
  const pass = runCli(['install', 'sample', '--severity=critical', '--json'])
  assert.equal(JSON.parse(pass.stdout).status, 'passed')
  assert.equal(JSON.parse(pass.stdout).findings[0].decision, 'warn')
})

test('reputation is advisory by default, optionally blocking or disabled', t => {
  const { runCli, write } = fixture(t, 'young')
  const options = ['install', 'sample', '--json']
  const result = runCli(options)
  assert.equal(result.status, 0)
  assert.equal(JSON.parse(result.stdout).findings[0].decision, 'warn')
  write('.npxsrc', '{"minAgeDays":3,"reputation":"block"}')
  const block = runCli(options)
  assert.equal(block.status, 1)
  assert.match(JSON.parse(block.stdout).findings[0].message, /3 days/)
  const off = runCli([...options, '--reputation=off'])
  assert.deepEqual(JSON.parse(off.stdout).findings, [])
})

test('invalid policies and flags return a structured error', t => {
  const { runCli, write } = fixture(t, 'clean')
  for (const setting of ['{"minAgeDays":-2}', '{"wrongKey":true}', '{"cache":"yes"}', '{']) {
    write('.npxsrc', setting)
    const result = runCli(['scan', '--json'])
    assert.equal(result.status, 2)
    assert.equal(JSON.parse(result.stdout).status, 'error')
  }
  write('.npxsrc','{}')
  for (const flag of ['--severity=none', '--bad-flag', '--color=blue']) {
    assert.equal(JSON.parse(runCli(['scan', '--json', flag]).stdout).exitCode, 2)
  }
})

test('install forwards shorthand development and exact flags', t => {
  const {runCli} = fixture(t, 'flags')
  const run = runCli(['install', '-DE', 'sample'])
  assert.equal(run.status, 0, run.stderr)
})

test('failed installation rolls back project files and the module tree', t => {
  const { runCli, write, read, cwd } = fixture(t, 'ci-fails')
  mkdirSync(join(cwd, 'node_modules'))
  write('node_modules/stable', 'original')
  const before = read('package-lock.json')
  const result = runCli(['install', 'sample', '--json'])
  assert.equal(result.status, 2)
  assert.match(JSON.parse(result.stdout).error, /ci failed/)
  assert.equal(read('node_modules/stable'), 'original')
  assert.equal(read('package-lock.json'), before)
  assert.equal(read('package.json'), '{}')
  assert.equal(existsSync(join(cwd, 'node_modules/partial')), false)
  assert.equal(existsSync(join(cwd, '.npxs-transaction')), false)
})
