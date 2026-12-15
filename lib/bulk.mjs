import semver from 'semver'
import { levels, malwareTitle } from './policy.mjs'

const endpoint = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk'
const batchSize = 100

async function query(packages, fetchFn) {
  const groups = Map.groupBy(packages, pkg => pkg.name)
  const payload = Object.fromEntries([...groups].map(([name, items]) => [name, items.map(pkg => pkg.version)]))
  const response = await fetchFn(endpoint, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    redirect: 'error', signal: AbortSignal.timeout(15_000)
  })
  if (!response.ok) throw new Error('HTTP ' + response.status)
  const report = await response.json()
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw new Error('invalid response')

  // npm omits names with no matches and groups the rest by name, not by version.
  const findings = []
  for (const [name, entries] of Object.entries(report)) {
    if (!groups.has(name) || !Array.isArray(entries)) throw new Error('unexpected advisory response for ' + name)
    for (const entry of entries) {
      if (!levels.includes(entry?.severity) || typeof entry.title !== 'string' || !entry.title.trim() ||
          (entry.url !== undefined && (typeof entry.url !== 'string' || !entry.url.startsWith('https://')))) {
        throw new Error('invalid advisory for ' + name)
      }
      const range = entry.vulnerable_versions
      if (typeof range !== 'string' || range.split('||').some(part => !part.trim()) || !semver.validRange(range)) {
        throw new Error('unsupported advisory range for ' + name)
      }
      const affected = new semver.Range(range, { includePrerelease: true })
      for (const { version, direct } of groups.get(name)) {
        if (!affected.test(version)) continue
        findings.push({
          name, version, direct, source: 'npm',
          kind: malwareTitle(entry.title) ? 'malware' : 'vulnerability',
          severity: entry.severity, message: entry.title, url: entry.url
        })
      }
    }
  }
  return findings
}

export async function scanNpmBulk(packages, fetchFn = fetch) {
  const unique = new Map()
  for (const { name, version, direct } of packages) {
    if (typeof name !== 'string' || !name || !semver.valid(version)) {
      throw new Error('Expected an exact npm package name and version')
    }
    const key = name + '@' + version
    unique.set(key, { name, version, direct: direct || !!unique.get(key)?.direct })
  }
  const items = [...unique.values()]
  const findings = []
  for (let i = 0; i < items.length; i += batchSize) {
    try {
      findings.push(...await query(items.slice(i, i + batchSize), fetchFn))
    } catch (error) {
      throw new Error('npm bulk advisory check failed: ' + error.message, { cause: error })
    }
  }
  return findings
}
