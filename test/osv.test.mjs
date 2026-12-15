import test from 'node:test'
import assert from 'node:assert/strict'
import { scanOsv } from '../lib/osv.mjs'

const pkg = { name: '@scope/example', version: '1.2.3', direct: true }
const dep = { name: 'dep', version: '2.0.1', direct: false }
const base = 'https://api.osv.dev/v1/'

test('sends exact npm versions in batches and accepts empty results', async () => {
  const packages = Array.from({ length: 101 }, (_, i) => ({ ...pkg, version: '1.0.' + i }))
  const sent = []
  const mock = async (url, options) => {
    assert.equal(url, base + 'querybatch')
    assert.equal(options.method, 'POST')
    assert.ok(options.signal instanceof AbortSignal)
    const { queries } = JSON.parse(options.body)
    assert.ok(queries.length > 0 && queries.length <= 100)
    sent.push(...queries)
    return Response.json({ results: queries.map(() => ({})) })
  }
  assert.deepEqual(await scanOsv([], mock), [])
  assert.deepEqual(await scanOsv(packages, mock), [])
  assert.deepEqual(sent, packages.map(({ name, version }) => ({ package: { ecosystem: 'npm', name }, version })))
})

test('preserves direct and transitive matches, caches IDs and drops withdrawn records', async () => {
  const requested = []
  const advisory = { id: 'GHSA-example' }
  const findings = await scanOsv([pkg, dep], async url => {
    if (url === base + 'querybatch') return Response.json({
      results: [{ vulns: [advisory] }, { vulns: [advisory, { id: 'GHSA-old' }] }]
    })
    requested.push(url)
    if (url === base + 'vulns/GHSA-old') return Response.json({ id: 'GHSA-old', withdrawn: '2025-01-02T00:00:00Z' })
    return Response.json({ ...advisory, database_specific: { severity: 'HIGH' }, summary: 'Test\nsummary' })
  })
  assert.deepEqual(requested, [base + 'vulns/GHSA-example', base + 'vulns/GHSA-old'])
  assert.deepEqual(findings, [pkg, dep].map(item => ({
    ...item, kind: 'vulnerability', severity: 'high', source: 'OSV',
    message: 'GHSA-example Test summary', url: 'https://osv.dev/vulnerability/GHSA-example'
  })))
})

async function scanRecords(records) {
  const vulns = Object.keys(records).map(id => ({ id }))
  return scanOsv([pkg], async url => {
    if (url === base + 'querybatch') return Response.json({ results: [{ vulns }] })
    const id = url.split('/').at(-1)
    return Response.json({ id, ...records[id] })
  })
}

test('treats OpenSSF malware records and aliases as critical even without a severity', async () => {
  const findings = await scanRecords({
    'MAL-2024-123': { summary: 'Known malicious package' },
    'GHSA-example': { aliases: ['MAL-2024-456'], database_specific: { severity: 'LOW' } }
  })
  assert.deepEqual(findings.map(f => [f.kind, f.severity]), [['malware', 'critical'], ['malware', 'critical']])
})

test('reads labels, scores and CVSS 3.x vectors, keeping unscored advisories visible', async () => {
  const findings = await scanRecords({
    a: { database_specific: { severity: 'MEDIUM' } },
    b: { severity: [{ score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] },
    c: { severity: [{ score: 'CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N' }] },
    d: { severity: [{ score: '3.9' }] },
    e: { affected: [{ package: { ecosystem: 'npm', name: pkg.name }, severity: [{ score: '7' }] }] },
    f: { summary: 'No score available' },
    g: { severity: [{ score: 'CVSS:3.1/AV:N' }] }
  })
  assert.deepEqual(findings.map(f => f.severity), ['moderate', 'critical', 'moderate', 'low', 'high', 'unknown', 'unknown'])
})

test('rejects invalid, truncated and unavailable OSV results', async () => {
  for (const data of [
    { results: [] }, { results: [null] }, { results: [{ error: 'unavailable' }] },
    { results: [{ vulns: [{}] }] }, { results: [{ next_page_token: 'next', vulns: [] }] }
  ]) {
    await assert.rejects(scanOsv([pkg], async () => Response.json(data)), /OSV/)
  }
  await assert.rejects(scanOsv([pkg], async () => new Response('', { status: 503 })), /OSV.*503/)
  await assert.rejects(scanOsv([pkg], async () => { throw new Error('offline') }), /OSV.*offline/)
  await assert.rejects(scanOsv([pkg], async () => new Response('not json')), /OSV/)
  await assert.rejects(scanRecords({ expected: { id: 'different' } }), /Invalid OSV advisory/)
})

test('recognizes malware titles without marking ordinary vulnerability descriptions as malware', async () => {
  const findings = await scanRecords({
    a: { summary: 'Malicious code in example', database_specific: { severity: 'LOW' } },
    b: { summary: 'Example lets a user submit malicious code', database_specific: { severity: 'LOW' } }
  })
  assert.deepEqual(findings.map(f => f.kind), ['malware', 'vulnerability'])
})

test('respects version-specific scores and severity boundaries', async () => {
  const affected = (version, score) => ({
    package: { name: pkg.name, ecosystem: 'npm' }, versions: [version], severity: [{ score }]
  })
  const findings = await scanRecords({
    example: { affected: [affected(pkg.version, '2.0'), affected('2.0.0', '9.5')] }
  })
  assert.equal(findings[0].severity, 'low')
  const scores = ['0', '0.1', '3.9', '4', '6.9', '7', '8.9', '9', '10', '11']
  const hits = await scanRecords(Object.fromEntries(scores.map((score, i) => ['entry' + i, {severity: [{score}]}])))
  assert.deepEqual(hits.map(f => f.severity), [
    'info', 'low', 'low', 'moderate', 'moderate', 'high', 'high', 'critical', 'critical', 'unknown'
  ])
})

test('retries a temporary upstream outage and uses the fresh result', async () => {
  let requests = 0
  const findings = await scanOsv([pkg], async () => {
    if (++requests === 1) return new Response('', { status: 503 })
    return Response.json({ results: [{}] })
  })
  assert.deepEqual(findings, [])
  assert.equal(requests, 2)
})
