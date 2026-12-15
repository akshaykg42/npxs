import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { detectManager, installManager, resolveManager } from '../lib/managers.mjs'

const integrity = 'sha512-' + Buffer.alloc(64).toString('base64')
const manifest = { name: 'sample', dependencies: { '@example/main': '^1.0.0' } }
const registry = 'https://registry.npmjs.org'
const expected = [
  { name: '@example/main', version: '1.2.3', direct: true, prefix: '', integrity,
    resolved: registry + '/@example/main/-/main-1.2.3.tgz' },
  { name: 'dep', version: '2.0.0', direct: false, prefix: '', integrity,
    resolved: registry + '/dep/-/dep-2.0.0.tgz' }
]

const pnpm = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@example/main':
        specifier: ^1.0.0
        version: 1.2.3(dep@2.0.0)
packages:
  '@example/main@1.2.3':
    resolution: { integrity: ${integrity} }
  dep@2.0.0:
    resolution: { integrity: ${integrity} }
snapshots:
  '@example/main@1.2.3(dep@2.0.0)':
    dependencies:
      dep: 2.0.0
  dep@2.0.0: {}
`

const bun = `{
  // Bun uses JSONC and trailing commas.
  "lockfileVersion": 1,
  "workspaces": {"": {"dependencies": {"@example/main":"^1.0.0"}}},
  "packages": {
    "@example/main": ["@example/main@1.2.3", "", {"dependencies":{"dep":"^2"}}, "${integrity}"],
    "@example/main/dep": ["dep@2.0.0", "", {}, "${integrity}"],
  },
}`

const classic = `# yarn lockfile v1

"@example/main@^1.0.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@example/main/-/main-1.2.3.tgz#abcdef"
  integrity ${integrity}
  dependencies:
    dep "^2"

dep@^2, dep@^2.0.0:
  version "2.0.0"
  resolved "https://registry.npmjs.org/dep/-/dep-2.0.0.tgz"
  integrity ${integrity}
`

const berry = `__metadata:
  version: 8
"sample@workspace:.":
  resolution: "sample@workspace:."
  dependencies:
    "@example/main": "npm:^1.0.0"
"@example/main@npm:^1.0.0":
  version: 1.2.3
  resolution: "@example/main@npm:1.2.3"
  dependencies:
    dep: "npm:^2"
  checksum: "10c0/zip-digest"
"dep@npm:^2, dep@npm:^2.0.0":
  version: 2.0.0
  resolution: "dep@npm:2.0.0"
`

function fixture(t, project = manifest) {
  const root = mkdtempSync(join(tmpdir(), 'npxs-manager-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const cwd = join(root, 'project')
  const stage = join(root, 'stage')
  for (const path of [cwd, stage]) {
    mkdirSync(path)
    writeFileSync(join(path, 'package.json'), JSON.stringify(project))
  }
  function scan(name, text, fetchFn = () => assert.fail('unexpected request')) {
    const manager = detectManager(cwd, name)
    writeFileSync(join(stage, manager.lockName), text)
    return resolveManager({ stage, cwd, manager, scanning: true, fetchFn })
  }
  return { root, cwd, stage, scan }
}

test('auto-detects lockfiles or packageManager and rejects ambiguous or binary locks', t => {
  const { cwd, stage } = fixture(t, { packageManager: 'pnpm@10.4.0' })
  assert.deepEqual(detectManager(cwd), { name: 'pnpm', lockName: 'pnpm-lock.yaml' })
  writeFileSync(join(cwd, 'yarn.lock'), classic)
  assert.equal(detectManager(cwd).name, 'yarn')
  writeFileSync(join(cwd, 'bun.lock'), bun)
  assert.throws(() => detectManager(cwd), /Multiple lockfiles/)
  assert.deepEqual(detectManager(cwd, 'bun'), { name: 'bun', lockName: 'bun.lock' })
  assert.throws(() => detectManager(cwd, 'unknown'), /Unsupported/)
  writeFileSync(join(stage, 'bun.lockb'), '')
  assert.throws(() => detectManager(stage), /binary/)
})

test('reads pnpm peers, nested Bun packages and grouped Yarn Classic selectors without a manager', async t => {
  const { scan } = fixture(t)
  for (const [name, text] of [['pnpm', pnpm], ['bun', bun], ['yarn', classic]]) {
    assert.deepEqual(await scan(name, text), expected)
  }
})

test('Berry looks up only pinned public metadata and does not trust a ZIP checksum as tarball integrity', async t => {
  const { scan } = fixture(t)
  const requests = []
  const packages = await scan('yarn', berry, async (url, options) => {
    requests.push(url)
    assert.equal(options.redirect, 'error')
    const { name, version, resolved } = expected[requests.length - 1]
    return Response.json({ name, version, dist: { tarball: resolved, integrity } })
  })
  assert.deepEqual(packages, expected)
  assert.deepEqual(requests, [registry + '/@example%2Fmain/1.2.3', registry + '/dep/2.0.0'])
  await assert.rejects(scan('yarn', berry, async () => Response.json({ name: 'other' })), /identity mismatch/)
})

test('fails closed on stale locks, broken edges, duplicate keys and unsupported sources', async t => {
  const { scan, stage } = fixture(t)
  for (const [name, text] of [['pnpm', pnpm], ['bun', bun], ['yarn', classic], ['yarn', berry]]) {
    await assert.rejects(scan(name, text.replaceAll('^1.0.0', '^3.0.0')), /stale|match package.json/i)
  }
  await assert.rejects(scan('pnpm', pnpm.replace('dep@2.0.0: {}', '')), /snapshot/)
  await assert.rejects(scan('bun', bun.replace('"lockfileVersion": 1', '"lockfileVersion": 1,"lockfileVersion": 1')), /duplicate/)
  await assert.rejects(scan('bun', bun.replace('"^2"', '"^3"')), /stale/)
  await assert.rejects(scan('yarn', classic.replace('registry.yarnpkg.com', 'other.invalid')), /archive source/)
  await assert.rejects(scan('yarn', berry.replace('dep@npm:2.0.0', 'dep@file:../local')), /npm resolution/)
  await assert.rejects(resolveManager({ stage, manager: detectManager(stage, 'yarn'), scanning: false }), /scans only/)
})

test('rejects executable config, unsupported sources and ancestor workspaces before invoking a manager', async t => {
  const { cwd, stage, root } = fixture(t)
  for (const [name, file] of [['pnpm', '.pnpmfile.cjs'], ['bun', 'bunfig.toml']]) {
    const manager = detectManager(cwd, name)
    await assert.rejects(resolveManager({ stage, cwd, manager, specs: ['file:../local'] }), /Invalid dependency/)
    writeFileSync(join(cwd, file), '')
    await assert.rejects(resolveManager({ stage, cwd, manager }), /configuration/)
    assert.throws(() => installManager({ cwd, manager }), /configuration/)
  }
  writeFileSync(join(root, 'package.json'), '{"workspaces":["stage"]}')
  await assert.rejects(resolveManager({ stage, manager: detectManager(stage, 'pnpm') }), /Workspace/)
})

for (const [name, text, version] of [['pnpm', pnpm, '11.0.0'], ['bun', bun, '1.3.0']]) {
  test(name + ' resolves in staging and only installs with a frozen lock and scripts disabled', async t => {
    const { cwd, stage, root } = fixture(t)
    const manager = detectManager(cwd, name)
    const previousPath = process.env.PATH
    process.env.PATH = root + ':' + previousPath
    t.after(() => { process.env.PATH = previousPath })
    writeFileSync(join(root, name), `#!/usr/bin/env node
      const { writeFileSync } = require('node:fs')
      const args = process.argv.slice(2)
      if (args[0] === '--version') console.log('${version}')
      else {
        writeFileSync('command.json', JSON.stringify(args))
        if (args[0] === 'add') writeFileSync('${manager.lockName}', ${JSON.stringify(text)})
      }
`, { mode: 0o755 })
    const args = dir => JSON.parse(readFileSync(join(dir, 'command.json')))
    const packages = await resolveManager({ stage, cwd, manager, specs: ['@example/main@1.2.3'], dev: true, exact: true })
    assert.deepEqual(packages, expected)
    assert.equal(existsSync(join(cwd, 'command.json')), false)
    for (const flag of ['--ignore-scripts', '--lockfile-only', name === 'pnpm' ? '--save-dev' : '--dev',
      name === 'pnpm' ? '--save-exact' : '--exact']) assert.ok(args(stage).includes(flag), flag)
    assert.ok(args(stage).includes(name === 'pnpm' ? '--ignore-pnpmfile' : '--config=/dev/null'))
    writeFileSync(join(cwd, manager.lockName), text)
    installManager({ cwd, manager })
    assert.equal(args(cwd)[0], 'install')
    assert.ok(args(cwd).includes('--ignore-scripts'))
    assert.ok(args(cwd).includes('--frozen-lockfile'))
  })
}
