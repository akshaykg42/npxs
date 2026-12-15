import { openCache } from './cache.mjs'
import { scanArchives } from './packages.mjs'
import { auditProject } from './npm.mjs'
import { scanNpmBulk } from './bulk.mjs'
import { scanOsv } from './osv.mjs'
import { scanReputation } from './reputation.mjs'
import { scanTypos } from './typos.mjs'

export async function blocked(stage, packages, options, out, details) {
  details.packageCount = packages.length
  const report = findings => out.report(findings, options.severity, options.reputation === 'block')
  if (report(scanTypos(packages))) return true
  if (details.manager === 'npm') {
    const audit = auditProject(stage, options.severity)
    if (report(audit.findings)) return true
    if (audit.status !== 0) throw new Error('npm audit failed')
  } else if (report(await scanNpmBulk(packages))) return true

  const { findings, hits } = await scanArchives(packages, options.cache ? openCache() : null)
  details.archiveCacheHits = hits
  if (report(findings)) return true
  out.log('Checked ' + packages.length + ' package' + (packages.length === 1 ? '' : 's') +
    ', reused ' + hits + ' archive check' + (hits === 1 ? '' : 's') + '.')
  if (report(await scanOsv(packages))) return true
  if (options.reputation === 'off') return false
  return report(await scanReputation(packages, { minAgeDays: options.minAgeDays }))
}
