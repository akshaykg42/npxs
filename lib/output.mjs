import { stripVTControlCharacters } from 'node:util'
import { levels } from './policy.mjs'

// Registry metadata, package names and errors may contain terminal control
// sequences, line breaks or bidirectional text overrides.
function clean(text) {
  return stripVTControlCharacters(String(text)).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ')
}

function decide({ kind, severity }, threshold, blockReputation) {
  if (kind === 'reputation') {
    if (severity === 'info') return 'info'
    return blockReputation ? 'block' : 'warn'
  }
  if (kind === 'vulnerability' && levels.includes(severity) &&
      levels.indexOf(severity) < levels.indexOf(threshold)) return 'warn'
  return 'block'
}

function nextStep({ kind, direct }) {
  switch (kind) {
    case 'typo': return 'Check the package name and scope against the official project documentation.'
    case 'malware': return 'Remove or replace the dependency that introduces this package and review the advisory.'
    case 'script': return 'Inspect the reported install hook and choose a release with reviewed scripts.'
    case 'reputation': return 'Review the publisher and release history or select a previously vetted version.'
    default: return direct
      ? 'Review the advisory and select a patched version of this dependency.'
      : 'Update the parent dependency to a release that includes a patched version.'
  }
}

export function createOutput({ json = false, color = 'auto', command = 'scan' } = {}) {
  const findings = []
  const colors = { block: 31, warn: 33, info: 36 }
  const useColor = !process.env.NO_COLOR &&
    (color === 'always' || (color === 'auto' && process.stderr.isTTY))

  function print({ decision, source, name, version, direct, kind, severity, message, url, nextStep }) {
    const label = decision.toUpperCase()
    const prefix = useColor ? '\x1b[1;' + colors[decision] + 'm' + label + '\x1b[0m' : label
    const target = version ? name + '@' + version : name
    const scope = direct ? '(direct)' : '(transitive)'
    const category = kind === 'vulnerability' ? severity : kind
    const line = ['[' + source + ']', target, scope, category, message, url]
    console.error(prefix + ' ' + clean(line.filter(Boolean).join(' ')))
    if (nextStep) console.error('  ' + clean(nextStep))
  }

  return {
    report(batch, threshold, blockReputation = false) {
      let blocked = false
      for (const finding of batch) {
        const decision = decide(finding, threshold, blockReputation)
        const entry = { ...finding, decision }
        if (decision === 'block') {
          blocked = true
          entry.nextStep = nextStep(finding)
        }
        findings.push(entry)
        if (!json) print(entry)
      }
      return blocked
    },
    log(text) {
      if (!json) console.log(String(text).split(/\r?\n/).map(clean).join('\n'))
    },
    finish(code, details = {}) {
      if (details.error instanceof Error) details = { ...details, error: details.error.message }
      if (json) {
        const status = code === 0 ? 'passed' : code === 1 ? 'blocked' : 'error'
        console.log(JSON.stringify({ status, exitCode: code, command, findings, ...details }))
      } else if (details.error) {
        console.error('npxs: ' + clean(details.error))
      }
    }
  }
}
