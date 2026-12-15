#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { lockedPackages, scanArchives } from './lib/packages.mjs'
import { levels, npmFindings, report } from './lib/policy.mjs'
import { scanOsv } from './lib/osv.mjs'
import { scanTypos } from './lib/typos.mjs'

const usage = `Usage: npxs install [--severity LEVEL] [package[@version] ...]
Levels: ${levels.join(', ')} (default critical)
Known malware, suspected typos, suspicious install scripts and unscored OSV advisories always block.
Public npm packages only. Sends package names and versions to npm and OSV.`
const manifest = 'package.json'
const lock = 'package-lock.json'
const flags = [
  '--global=false', '--workspaces=false', '--ignore-scripts', '--no-fund', '--include=dev', '--include=optional',
  '--include=peer', '--allow-git=none', '--allow-file=none',
  '--allow-directory=none', '--allow-remote=none'
]

function npm(cwd, command, ...args) {
  // Explicit prefix prevents npm from selecting an ancestor workspace's lockfile.
  const result = spawnSync('npm', [command, '--prefix=' + resolve(cwd), ...args], {
    cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit']
  })
  if (result.error) throw result.error
  if (result.status !== 0 && !(command === 'audit' && result.status === 1)) {
    throw new Error('npm ' + command + ' failed')
  }
  return result
}

function validateProject(original) {
  if (JSON.parse(original).workspaces || existsSync('npm-shrinkwrap.json') || existsSync('.npmrc')) {
    throw new Error('Workspaces, shrinkwrap and project .npmrc files are unsupported')
  }
  const [major, minor] = npm('.', '--version').stdout.trim().split('.').map(Number)
  if (!(major > 11 || (major === 11 && minor >= 16))) {
    throw new Error('Use npm 11.16 or newer for dependency source restrictions')
  }
  // npm can emit a clean-looking audit report without querying the registry offline.
  if (npm('.', 'config', 'get', 'offline').stdout.trim() !== 'false') {
    throw new Error('npm offline mode prevents a complete audit')
  }
}

async function blocked(stage, packages, threshold) {
  if (report(scanTypos(packages), threshold)) return true
  const audit = npm(stage, 'audit', '--json', '--audit-level=' + threshold, ...flags)
  if (report(npmFindings(audit), threshold)) return true
  if (audit.status !== 0) throw new Error('npm audit failed')
  // Only disclose identities to OSV after verifying the archives are publicly accessible.
  if (report(await scanArchives(packages), threshold)) return true
  return report(await scanOsv(packages), threshold)
}

function readLock() {
  return existsSync(lock) ? readFileSync(lock, 'utf8') : null
}

async function install(specs, threshold) {
  const requested = specs.map(spec => {
    const match = /^((?:@[\w.-]+\/)?[a-z0-9][\w.-]*)(?:@[\w.*^~<>=| +\-]+)?$/i.exec(spec)
    if (!match) throw new Error('Expected registry package names with optional versions or tags')
    return { name: match[1], direct: true }
  })
  if (report(scanTypos(requested), threshold)) return 1
  const original = readFileSync(manifest, 'utf8')
  validateProject(original)
  const previousLock = readLock()
  const stage = mkdtempSync(join(tmpdir(), 'npxs-'))
  try {
    writeFileSync(join(stage, manifest), original)
    if (previousLock !== null) writeFileSync(join(stage, lock), previousLock)
    npm(stage, 'install', '--package-lock-only', '--save', '--no-audit', ...flags, '--', ...specs)
    const resolved = readFileSync(join(stage, lock), 'utf8')
    const proposed = readFileSync(join(stage, manifest), 'utf8')
    const packages = lockedPackages(JSON.parse(resolved))
    if (await blocked(stage, packages, threshold)) return 1

    if (readFileSync(manifest, 'utf8') !== original || readLock() !== previousLock) {
      throw new Error('Project files changed during scan')
    }
    console.log('Checks passed. Installing the verified lockfile with scripts disabled.')
    if (specs.length) writeFileSync(manifest, proposed)
    writeFileSync(lock, resolved)
    process.stdout.write(npm('.', 'ci', '--no-audit', ...flags).stdout)
    return 0
  } finally {
    rmSync(stage, { recursive: true, force: true })
  }
}

try {
  const { values, positionals: [command, ...specs] } = parseArgs({
    allowPositionals: true,
    options: {
      severity: { type: 'string', default: 'critical' },
      help: { type: 'boolean', short: 'h' }
    }
  })
  if (values.help) console.log(usage)
  else if (command !== 'install' || !levels.includes(values.severity)) throw new Error(usage)
  else process.exitCode = await install(specs, values.severity)
} catch (error) {
  console.error('npxs:', error.message)
  process.exitCode = 2
}
