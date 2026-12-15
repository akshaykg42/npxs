const day = 86_400_000
const maxBytes = 16 * 1024 * 1024
const hookNames = ['preinstall', 'install', 'postinstall']

async function metadata(name, fetchFn) {
  // Full registry metadata contains publication times and historical manifests.
  const path = encodeURIComponent(name).replace(/^%40/, '@')
  const response = await fetchFn('https://registry.npmjs.org/' + path, {
    headers: { Accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(15_000)
  })
  if (!response.ok) throw new Error('HTTP ' + response.status)
  const chunks = []
  let bytes = 0
  for await (const chunk of response.body) {
    bytes += chunk.length
    if (bytes > maxBytes) throw new Error('metadata exceeds 16 MiB')
    chunks.push(chunk)
  }
  const data = JSON.parse(Buffer.concat(chunks))
  if (data?.name !== name || !data.versions || !data.time) throw new Error('missing package history')
  return data
}

function finding({ name, version, direct }, severity, message) {
  return { name, version, direct, kind: 'reputation', source: 'npm registry', severity, message }
}

function maintainers(release) {
  return new Set((release.maintainers ?? []).map(person => person?.name).filter(Boolean))
}

function dependencyCount(release) {
  return Object.keys({ ...release.dependencies, ...release.optionalDependencies }).length
}

function inspect(pkg, data, minAgeDays) {
  const current = data.versions[pkg.version]
  if (!current || current.name !== pkg.name || current.version !== pkg.version) {
    return [finding(pkg, 'info', 'No matching registry metadata for this version.')]
  }
  const published = Date.parse(data.time[pkg.version])
  if (!Number.isFinite(published)) return [finding(pkg, 'info', 'Missing publication time.')]
  const findings = []
  const warn = (severity, message) => findings.push(finding(pkg, severity, message))
  const cutoff = Date.now() - minAgeDays * day
  if (minAgeDays > 0 && published > cutoff) {
    const subject = Date.parse(data.time.created) > cutoff ? 'Package and version' : 'Version'
    const unit = minAgeDays === 1 ? 'day' : 'days'
    warn('moderate', `${subject} published less than ${minAgeDays} ${unit} ago (${data.time[pkg.version]}).`)
  }

  // Compare by publication order, excluding later releases and current top-level maintainers.
  let before
  let latest = -Infinity
  const publishers = new Set()
  for (const [version, release] of Object.entries(data.versions)) {
    const time = Date.parse(data.time[version])
    if (!Number.isFinite(time) || time >= published || release?.version !== version || release.name !== pkg.name) continue
    if (release._npmUser?.name) publishers.add(release._npmUser.name)
    if (time > latest) {
      before = release
      latest = time
    }
  }
  if (!before) {
    warn('info', 'No earlier release available for publisher or change comparisons.')
    return findings
  }
  const publisher = current._npmUser?.name
  if (!publisher || !publishers.size) warn('info', 'Publisher history unavailable.')
  else if (!publishers.has(publisher)) {
    warn('moderate', `Publisher "${publisher}" was not seen on earlier releases of this package.`)
  }

  const prior = maintainers(before)
  const now = maintainers(current)
  if (!prior.size || !now.size) warn('info', 'Maintainer history unavailable.')
  else if (![...now].some(name => prior.has(name))) {
    warn('high', `No maintainers in common with the preceding release ${before.version}.`)
  }

  const added = hookNames.filter(hook => current.scripts?.[hook] && !before.scripts?.[hook])
  if (added.length) warn('moderate', `New install hooks since ${before.version}: ${added.join(', ')}.`)
  const start = dependencyCount(before)
  const end = dependencyCount(current)
  if (end - start >= 5 && end >= start * 1.5) {
    warn('moderate', `Runtime and optional dependencies grew from ${start} in ${before.version} to ${end}.`)
  }
  return findings
}

export async function scanReputation(packages, { minAgeDays = 7, fetchFn = fetch } = {}) {
  const groups = [...Map.groupBy(packages, pkg => pkg.name)]
  const findings = []
  for (let i = 0; i < groups.length; i += 4) {
    const results = await Promise.all(groups.slice(i, i + 4).map(async ([name, versions]) => {
      let data
      try {
        data = await metadata(name, fetchFn)
      } catch (error) {
        return versions.map(pkg => finding(pkg, 'info', 'Registry history unavailable. ' + error.message))
      }
      return versions.flatMap(pkg => {
        try {
          return inspect(pkg, data, minAgeDays)
        } catch {
          return [finding(pkg, 'info', 'Invalid registry release metadata.')]
        }
      })
    }))
    findings.push(...results.flat())
  }
  return findings
}
