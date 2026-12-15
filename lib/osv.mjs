import { setTimeout as delay } from 'node:timers/promises'
import { levels, malwareTitle } from './policy.mjs'

const batchSize = 100
const detailConcurrency = 6

// FIRST CVSS v3.0/v3.1 base score. Only the eight base metrics affect this score.
function cvss3(vector) {
  const [, ...metrics] = vector.split('/')
  const m = Object.fromEntries(metrics.map(pair => pair.split(':')))
  if (!['U', 'C'].includes(m.S)) return NaN
  const changed = m.S === 'C'
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV]
  const ac = { L: 0.77, H: 0.44 }[m.AC]
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR]
  const ui = { N: 0.85, R: 0.62 }[m.UI]
  const weight = { N: 0, L: 0.22, H: 0.56 }
  const iss = 1 - (1 - weight[m.C]) * (1 - weight[m.I]) * (1 - weight[m.A])
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss
  if (impact <= 0) return 0
  const base = (changed ? 1.08 : 1) * (impact + 8.22 * av * ac * pr * ui)
  return Math.ceil(Math.round(Math.min(base, 10) * 100000) / 10000) / 10
}

function rating(value) {
  if (typeof value !== 'number' && typeof value !== 'string') return 'unknown'
  const label = String(value).toLowerCase()
  if (label === 'medium') return 'moderate'
  if (levels.includes(label)) return label
  const score = /^CVSS:3\.[01]\//.test(value) ? cvss3(value) : Number(value)
  if (score === 0 && label.trim()) return 'info'
  if (!(score > 0 && score <= 10)) return 'unknown'
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'moderate'
  return 'low'
}

function severity(record, { name, version }) {
  const ratings = [record.database_specific?.severity]
  for (const item of record.severity ?? []) ratings.push(item.score)
  for (const item of record.affected ?? []) {
    if (item.package?.ecosystem !== 'npm' || item.package.name !== name) continue
    if (item.versions?.length && !item.ranges?.length && !item.versions.includes(version)) continue
    ratings.push(item.database_specific?.severity, item.ecosystem_specific?.severity)
    for (const metric of item.severity ?? []) ratings.push(metric.score)
  }
  const reported = new Set(ratings.map(rating))
  return levels.findLast(level => reported.has(level)) ?? 'unknown'
}

function validResponse(data) {
  return data && typeof data === 'object' && !Array.isArray(data) &&
    !data.error && !data.next_page_token && !data.nextPageToken
}

async function request(fetchFn, path, options = {}) {
  try {
    const query = () => fetchFn('https://api.osv.dev/v1/' + path, {
      ...options, signal: AbortSignal.timeout(15_000), redirect: 'error'
    })
    let response = await query()
    if ([502, 503, 504].includes(response.status)) {
      await response.body?.cancel()
      await delay(500)
      response = await query()
    }
    if (!response.ok) throw new Error('HTTP ' + response.status)
    const data = await response.json()
    if (!validResponse(data)) throw new Error('invalid or incomplete response')
    return data
  } catch (error) {
    throw new Error('OSV ' + path + ' failed: ' + error.message, { cause: error })
  }
}

async function queryBatch(packages, fetchFn) {
  const queries = packages.map(({ name, version }) => ({ package: { ecosystem: 'npm', name }, version }))
  const { results } = await request(fetchFn, 'querybatch', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries })
  })
  if (!Array.isArray(results) || results.length !== packages.length) {
    throw new Error('Incomplete OSV batch response')
  }
  return results.flatMap((result, i) => {
    // OSV returns {} for each query with no matches.
    if (!validResponse(result) || (Object.keys(result).length && !Array.isArray(result.vulns))) {
      throw new Error('Invalid or incomplete OSV query result')
    }
    return (result.vulns ?? []).map(match => {
      if (typeof match?.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.:_-]*$/.test(match.id)) {
        throw new Error('Invalid OSV advisory identifier')
      }
      return { pkg: packages[i], id: match.id }
    })
  })
}

export async function scanOsv(packages, fetchFn = fetch) {
  const matches = []
  for (let i = 0; i < packages.length; i += batchSize) {
    matches.push(...await queryBatch(packages.slice(i, i + batchSize), fetchFn))
  }
  // The batch endpoint returns identifiers only. Fetch each distinct advisory once.
  const ids = [...new Set(matches.map(match => match.id))]
  const records = new Map()
  for (let i = 0; i < ids.length; i += detailConcurrency) {
    await Promise.all(ids.slice(i, i + detailConcurrency).map(async id => {
      const record = await request(fetchFn, 'vulns/' + encodeURIComponent(id))
      if (record.id !== id ||
          (record.withdrawn !== undefined && !Number.isFinite(Date.parse(record.withdrawn))) ||
          (record.summary !== undefined && typeof record.summary !== 'string') ||
          (record.aliases !== undefined && (!Array.isArray(record.aliases) ||
            record.aliases.some(alias => typeof alias !== 'string')))) {
        throw new Error('Invalid OSV advisory for ' + id)
      }
      records.set(id, record)
    }))
  }

  const findings = []
  for (const { pkg, id } of matches) {
    const record = records.get(id)
    if (record.withdrawn) continue
    const malware = malwareTitle(record.summary) || [id, ...(record.aliases ?? [])].some(alias => alias.startsWith('MAL-'))
    const summary = record.summary?.replace(/[\p{Cc}\p{Cf}]/gu, ' ').trim().slice(0, 240)
    findings.push({
      name: pkg.name, version: pkg.version, direct: pkg.direct, source: 'OSV',
      kind: malware ? 'malware' : 'vulnerability',
      severity: malware ? 'critical' : severity(record, pkg),
      message: summary ? id + ' ' + summary : id,
      url: 'https://osv.dev/vulnerability/' + encodeURIComponent(id)
    })
  }
  return findings
}
