#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const usage = 'Usage: npxs install [package[@version] ...]'
const manifest = 'package.json'
const lock = 'package-lock.json'
const flags = [
  '--global=false', '--ignore-scripts', '--no-fund', '--include=dev', '--include=optional',
  '--include=peer', '--allow-git=none', '--allow-file=none',
  '--allow-directory=none', '--allow-remote=none'
]

function npm(cwd, args, audit = false) {
  const result = spawnSync('npm', args, {
    cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit']
  })
  if (result.error) throw result.error
  if (result.status !== 0 && !(audit && result.status === 1)) {
    throw new Error('npm ' + args[0] + ' failed')
  }
  return result
}

function checkAudit(cwd) {
  const result = npm(cwd, ['audit', '--json', '--audit-level=critical', ...flags], true)
  const report = JSON.parse(result.stdout)
  const count = report.metadata?.vulnerabilities?.critical
  if (report.error || report.auditReportVersion !== 2 ||
      !Number.isSafeInteger(count) || count < 0 || !report.vulnerabilities) {
    throw new Error('Incomplete npm audit report')
  }
  const critical = Object.entries(report.vulnerabilities)
    .filter(([, entry]) => entry.severity === 'critical')
  if (count || critical.length) {
    console.error('Installation blocked by critical vulnerabilities')
    for (const [name, entry] of critical) {
      console.error(name, entry.range, entry.isDirect ? '(direct)' : '(transitive)')
      for (const via of entry.via ?? []) {
        if (via?.severity === 'critical') console.error(' ', via.title, via.url)
      }
    }
    return false
  }
  if (result.status !== 0) throw new Error('npm audit failed')
  return true
}

function install(packages) {
  if (packages.some(spec => !/^(?:@[\w.-]+\/)?[a-z0-9][\w.-]*(?:@[\w.*^~<>=| +\-]+)?$/i.test(spec))) {
    throw new Error('Expected registry package names with optional versions or tags')
  }
  const version = npm(process.cwd(), ['--version']).stdout.trim().split('.').map(Number)
  if (!(version[0] > 11 || (version[0] === 11 && version[1] >= 16))) {
    throw new Error('Use npm 11.16 or newer for dependency source restrictions')
  }
  const original = readFileSync(manifest)
  if (JSON.parse(original).workspaces || existsSync('npm-shrinkwrap.json') || existsSync('.npmrc')) {
    throw new Error('Workspaces, shrinkwrap and project .npmrc files are unsupported')
  }
  const previousLock = existsSync(lock) ? readFileSync(lock) : null
  const stage = mkdtempSync(join(tmpdir(), 'npxs-'))
  try {
    writeFileSync(join(stage, manifest), original)
    if (previousLock) writeFileSync(join(stage, lock), previousLock)
    npm(stage, ['install', '--package-lock-only', '--no-audit', ...flags, '--', ...packages])
    const resolved = readFileSync(join(stage, lock))
    const tree = JSON.parse(resolved)
    for (const [path, entry] of Object.entries(tree.packages)) {
      if (path && (entry.link || (!entry.inBundle &&
          (!entry.integrity || !entry.resolved?.startsWith('https://'))))) {
        throw new Error('Unsupported lock entry: ' + path)
      }
    }
    if (!checkAudit(stage)) return 1
    const currentLock = existsSync(lock) ? readFileSync(lock) : null
    if (!readFileSync(manifest).equals(original) ||
        !(previousLock ? previousLock.equals(currentLock ?? Buffer.alloc(0)) : !currentLock)) {
      throw new Error('Project files changed during audit')
    }
    console.log('No critical advisories reported. Installing audited lockfile with scripts disabled.')
    if (packages.length) writeFileSync(manifest, readFileSync(join(stage, manifest)))
    writeFileSync(lock, resolved)
    const result = npm(process.cwd(), ['ci', '--no-audit', ...flags])
    process.stdout.write(result.stdout)
    return 0
  } finally {
    rmSync(stage, { recursive: true, force: true })
  }
}

const [command, ...packages] = process.argv.slice(2)
try {
  if (command === '--help' || command === '-h') console.log(usage)
  else if (command === 'install') process.exitCode = install(packages)
  else throw new Error(usage)
} catch (error) {
  console.error('npxs:', error.message)
  process.exitCode = 2
}
