export const levels = ['info', 'low', 'moderate', 'high', 'critical']

// Published malware advisories can lack a MAL identifier or a severity score.
export function malwareTitle(title) {
  return /^\s*(?:malicious (?:package|code)|malware|package contains malware)\b/i.test(title)
}

export function npmFindings({ stdout, status }) {
  const report = JSON.parse(stdout)
  const counts = report.metadata?.vulnerabilities
  const entries = report.vulnerabilities
  if (report.error || report.auditReportVersion !== 2 || !entries || Array.isArray(entries) ||
      typeof entries !== 'object' || !counts) throw new Error('Incomplete npm audit report')

  const findings = Object.entries(entries).map(([name, entry]) => {
    if (!levels.includes(entry.severity) || !Array.isArray(entry.via)) {
      throw new Error('Invalid npm audit entry for ' + name)
    }
    const advisories = entry.via.filter(via => typeof via !== 'string')
    if (!entry.via.length || advisories.some(via => !levels.includes(via?.severity) ||
        levels.indexOf(via.severity) > levels.indexOf(entry.severity) || typeof via.title !== 'string')) {
      throw new Error('Inconsistent npm advisory for ' + name)
    }
    const malicious = advisories.find(via => malwareTitle(via.title))
    const primary = malicious ?? advisories.find(via => via.severity === entry.severity)
    return {
      name, version: entry.range, direct: entry.isDirect, source: 'npm',
      kind: malicious ? 'malware' : 'vulnerability', severity: entry.severity,
      message: primary?.title ?? 'Affected through ' + entry.via.filter(v => typeof v === 'string').join(', '),
      url: primary?.url
    }
  })
  for (const level of levels) {
    if (counts[level] !== findings.filter(f => f.severity === level).length) {
      throw new Error('Inconsistent npm audit counts')
    }
  }
  if (counts.total !== findings.length || (status !== 0 && !findings.length)) {
    throw new Error('Incomplete npm audit report')
  }
  return findings
}

export function report(findings, threshold) {
  let blocked = false
  for (const { name, version, direct, kind, source, severity, message, url } of findings) {
    const stop = kind !== 'vulnerability' || severity === 'unknown' ||
      levels.indexOf(severity) >= levels.indexOf(threshold)
    blocked ||= stop
    const target = version ? name + '@' + version : name
    const scope = direct ? 'direct' : 'transitive'
    const label = kind === 'vulnerability' ? severity : kind
    const line = [stop ? 'BLOCK' : 'WARN', '[' + source + ']', target, '(' + scope + ')', label, message, url]
    console.error(line.filter(Boolean).join(' ').replace(/[\p{Cc}\p{Cf}]/gu, ' '))
  }
  return blocked
}
