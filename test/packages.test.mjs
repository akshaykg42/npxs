import { test } from 'node:test'
import assert from 'node:assert/strict'
import { lockedPackages } from '../lib/packages.mjs'

const entry = {
  version: '1.2.3', resolved: 'https://registry.npmjs.org/@org/example/-/example-1.2.3.tgz',
  integrity: 'sha512-AA=='
}
const lock = paths => ({
  lockfileVersion: 3, packages: { '': { devDependencies: { alias: 'npm:@org/example@1.2.3' } }, ...paths }
})

test('checks actual scoped package names and keeps separate versions of nested dependencies', () => {
  const packages = lockedPackages(lock({
    'node_modules/a/node_modules/@org/example': entry,
    'node_modules/alias': { ...entry, name: '@org/example' },
    'node_modules/b/node_modules/@org/example': { ...entry, version: '1.0.0' }
  }))
  assert.deepEqual(packages.map(p => [p.name, p.version, p.direct]), [
    ['@org/example', '1.2.3', true], ['@org/example', '1.0.0', false]
  ])
})

test('rejects unsupported or conflicting sources before scanning', () => {
  for (const change of [{ link: true }, { integrity: '' }, { resolved: 'https://example.invalid/a.tgz' }]) {
    assert.throws(() => lockedPackages(lock({ 'node_modules/example': { ...entry, ...change } })))
  }
  assert.throws(() => lockedPackages(lock({
    'node_modules/example': entry,
    'node_modules/a/node_modules/example': { ...entry, integrity: 'sha512-BB==' }
  })), /Conflicting integrity/)
})
