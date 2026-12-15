import assert from 'node:assert/strict'
import test from 'node:test'
import { scanReputation } from '../lib/reputation.mjs'

const pkg = { name: '@scope/sample', version: '1.1.0', direct: false }
const old = '2020-01-01T00:00:00Z'
const current = '2020-02-01T00:00:00Z'

function release(version, name = 'alice') {
  return { name: pkg.name, version, _npmUser: { name }, maintainers: [{ name }] }
}

function history() {
  return {
    name: pkg.name,
    time: { created: old, '1.0.0': old, '1.1.0': current },
    versions: { '1.0.0': release('1.0.0'), '1.1.0': release('1.1.0') }
  }
}

function scan(data, options = {}) {
  return scanReputation([pkg], { fetchFn: async () => Response.json(data), ...options })
}

test('age checks target the requested version and honor the configurable day limit', async () => {
  const data = history()
  const fresh = new Date(Date.now() - 2 * 86_400_000).toISOString()
  data.time['1.1.0'] = fresh
  const [result] = await scan(data)
  assert.deepEqual(result, {
    ...pkg, kind: 'reputation', source: 'npm registry', severity: 'moderate',
    message: `Version published less than 7 days ago (${fresh}).`
  })
  assert.deepEqual(await scan(data, { minAgeDays: 1 }), [])
  assert.deepEqual(await scan(data, { minAgeDays: 0 }), [])
})

test('publisher history excludes future releases and flags complete maintainer turnover', async () => {
  const data = history()
  data.versions['1.1.0'] = release('1.1.0', 'bob')
  data.versions['1.2.0'] = release('1.2.0', 'bob')
  data.time['1.2.0'] = '2020-04-01T00:00:00Z'
  data.maintainers = [{ name: 'bob' }]
  const results = await scan(data)
  assert.deepEqual(results.map(r => r.severity), ['moderate', 'high'])
  assert.match(results[0].message, /Publisher "bob"/)
  assert.match(results[1].message, /No maintainers in common.*1\.0\.0/)
  data.versions['1.0.0'].maintainers.push({ name: 'bob' })
  data.versions['0.9.0'] = release('0.9.0', 'bob')
  data.time['0.9.0'] = '2019-12-01T00:00:00Z'
  assert.deepEqual(await scan(data), [])
})

test('compares hooks and material dependency growth against the preceding publication', async () => {
  const data = history()
  const last = release('0.9.4')
  data.time['0.9.4'] = '2020-01-15T00:00:00Z'
  data.versions['0.9.4'] = last
  last.scripts = { install: 'old' }
  last.dependencies = { a: '1' }
  const selected = data.versions['1.1.0']
  selected.scripts = { install: 'changed', postinstall: 'new', test: 'test' }
  selected.dependencies = { a: '1', b: '1', c: '1', d: '1', e: '1' }
  selected.optionalDependencies = { a: '1', f: '1' }
  selected.devDependencies = { test: '1' }
  const results = await scan(data)
  assert.deepEqual(results.map(r => r.severity), ['moderate', 'moderate'])
  assert.match(results[0].message, /0\.9\.4: postinstall\./)
  assert.match(results[1].message, /from 1 in 0\.9\.4 to 6/)
  delete selected.optionalDependencies.f
  assert.equal((await scan(data)).length, 1)
})

test('one fetch per package name uses scoped registry paths and a timeout', async () => {
  const calls = []
  const results = await scanReputation([pkg, { ...pkg, version: '1.0.0', direct: true }], {
    fetchFn: async (url, options) => {
      calls.push({ url, options })
      return Response.json(history())
    }
  })
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, 'https://registry.npmjs.org/@scope%2Fsample')
  assert.ok(calls[0].options.signal instanceof AbortSignal)
  assert.equal(calls[0].options.redirect, 'error')
  assert.equal(results.length, 1)
  assert.equal(results[0].version, '1.0.0')
  assert.equal(results[0].direct, true)
  assert.equal(results[0].severity, 'info')
})

test('limits concurrent requests across package names', async () => {
  let active = 0
  let peak = 0
  const packages = Array.from({ length: 9 }, (_, i) => ({ ...pkg, name: 'example-' + i }))
  const results = await scanReputation(packages, {
    fetchFn: async () => {
      peak = Math.max(peak, ++active)
      await new Promise(resolve => setImmediate(resolve))
      active--
      return new Response('', { status: 503 })
    }
  })
  assert.equal(peak, 4)
  assert.deepEqual(results.map(r => r.name), packages.map(p => p.name))
})

test('missing metadata and network failures are informational and do not infer new publishers', async () => {
  const data = history()
  delete data.versions['1.0.0']._npmUser
  delete data.versions['1.1.0'].maintainers
  const missing = await scan(data)
  assert.equal(missing.length, 2)
  assert.ok(missing.every(r => r.severity === 'info'))
  for (const fetchFn of [
    async () => { throw new Error('offline') },
    async () => new Response('', { status: 429 }),
    async () => new Response('invalid json'),
    async () => Response.json({ ...data, name: 'other' }),
    async () => Response.json({ ...data, versions: { '1.1.0': release('2.0.0') } }),
    async () => Response.json({ ...data, time: {} })
  ]) {
    const [result] = await scanReputation([pkg], { fetchFn })
    assert.equal(result.severity, 'info')
    assert.equal(result.kind, 'reputation')
    assert.equal(result.name, pkg.name)
  }
})
