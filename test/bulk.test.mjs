import test from 'node:test'
import assert from 'node:assert/strict'
import { scanNpmBulk } from '../lib/bulk.mjs'

const pkg = { name: '@scope/sample', version: '1.0.0', direct: false }
const advisory = {
  id: 123, title: 'Example advisory', url: 'https://example.com/advisories/123',
  severity: 'high', vulnerable_versions: '<1.2.0 || >=2.0.0 <2.0.1'
}

test('npm bulk groups exact versions and reports only those in each advisory range', async () => {
  const packages = [
    pkg, { ...pkg, direct: true }, { ...pkg, version: '1.2.0' },
    { ...pkg, version: '2.0.0' }, { ...pkg, name: 'other' }
  ]
  const result = await scanNpmBulk(packages, async (url, options) => {
    assert.equal(url, 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk')
    assert.equal(options.method, 'POST')
    assert.equal(options.redirect, 'error')
    assert.ok(options.signal instanceof AbortSignal)
    assert.deepEqual(JSON.parse(options.body), {
      '@scope/sample': ['1.0.0', '1.2.0', '2.0.0'], other: ['1.0.0']
    })
    return Response.json({ [pkg.name]: [advisory] })
  })
  const expected = {
    ...pkg, source: 'npm', kind: 'vulnerability', severity: 'high',
    message: advisory.title, url: advisory.url
  }
  assert.deepEqual(result, [{ ...expected, direct: true }, { ...expected, version: '2.0.0' }])
})

test('npm bulk catches malware advisories on prereleases even at low severity', async () => {
  const result = await scanNpmBulk([{ ...pkg, version: '1.0.0-beta.2' }], async () => Response.json({
    [pkg.name]: [{ ...advisory, title: 'Malicious package in sample', severity: 'low', vulnerable_versions: '*' }]
  }))
  assert.equal(result[0].kind, 'malware')
  assert.equal(result[0].severity, 'low')
})

test('npm bulk limits the number of versions per request and skips empty trees', async () => {
  const packages = Array.from({ length: 101 }, (_, i) => ({ ...pkg, version: '1.0.' + i }))
  const counts = []
  const mock = async (url, options) => {
    counts.push(JSON.parse(options.body)[pkg.name].length)
    return Response.json({})
  }
  assert.deepEqual(await scanNpmBulk([], mock), [])
  assert.deepEqual(await scanNpmBulk(packages, mock), [])
  assert.deepEqual(counts, [100, 1])
})

test('npm bulk rejects network errors, malformed responses and unsupported advisory ranges', async () => {
  for (const data of [
    null, [], { error: 'unavailable' }, { other: [advisory] }, { [pkg.name]: {} },
    { [pkg.name]: [null] }, { [pkg.name]: [{ ...advisory, severity: 'unknown' }] },
    { [pkg.name]: [{ ...advisory, title: '' }] },
    ...['bad', '', '|| 1', '1 || ', null].map(range => ({ [pkg.name]: [{ ...advisory, vulnerable_versions: range }] }))
  ]) {
    await assert.rejects(scanNpmBulk([pkg], async () => Response.json(data)), /npm bulk/)
  }
  await assert.rejects(scanNpmBulk([pkg], async () => new Response('unavailable')), /npm bulk/)
  await assert.rejects(scanNpmBulk([pkg], async () => new Response('', { status: 429 })), /npm bulk.*429/)
  await assert.rejects(scanNpmBulk([pkg], async () => { throw new Error('offline') }), /npm bulk.*offline/)
  await assert.rejects(scanNpmBulk([{ ...pkg, version: '^1' }], async () => Response.json({})), /exact/)
})
