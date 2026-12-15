import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { lockedPackages } from './packages.mjs'
import { npmFindings } from './policy.mjs'

const flags = [
  '--global=false', '--workspaces=false', '--ignore-scripts', '--no-fund', '--include=dev', '--include=optional',
  '--include=peer', '--allow-git=none', '--allow-file=none',
  '--allow-directory=none', '--allow-remote=none'
]

function npm(cwd, command, ...args) {
  // Explicit prefix prevents npm from selecting an ancestor workspace's lockfile.
  const result = spawnSync('npm', [command, '--prefix=' + resolve(cwd), ...args], {
    cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  if (result.error) throw result.error
  if (result.status !== 0 && !(command === 'audit' && result.status === 1)) {
    throw new Error('npm ' + command + ' failed. ' + result.stderr.trim().slice(0, 1200))
  }
  return result
}

function validateNpm(stage, installing) {
  const [major, minor] = npm(stage, '--version').stdout.trim().split('.').map(Number)
  if (!(major > 11 || (major === 11 && minor >= 16))) {
    throw new Error('Use npm 11.16 or newer for dependency source restrictions')
  }
  // npm can emit a clean-looking audit report without querying the registry offline.
  const settings = npm(stage, 'config', 'get', 'offline', 'dry-run', 'package-lock-only').stdout.trim().split(/\r?\n/)
  if (!settings.includes('offline=false')) {
    throw new Error('npm offline mode prevents a complete audit')
  }
  // A successful no-op ci would cause the transaction to discard the original tree.
  if (installing && (!settings.includes('dry-run=false') || !settings.includes('package-lock-only=false'))) {
    throw new Error('Disable npm dry-run and package-lock-only before installing')
  }
}

function verifyLock(stage, project, tree) {
  const root = tree.packages['']
  for (const key of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    // npm drops regular declarations shadowed by an optional dependency.
    const declared = { ...project[key] }
    if (key === 'dependencies') {
      for (const name of Object.keys(project.optionalDependencies ?? {})) delete declared[name]
    }
    if (!isDeepStrictEqual(declared, root[key] ?? {})) {
      throw new Error(`Update package-lock.json to match package.json (${key})`)
    }
  }
  npm(stage, 'ci', '--dry-run', '--no-audit', ...flags)
}

export function resolveNpm({stage, project, locked, options}) {
  validateNpm(stage, options.command !== 'scan')
  if (!locked) {
    const save = options.dev ? '--save-dev' : options.prod ? '--save-prod' : '--save'
    const exact = options.exact ? ['--save-exact'] : []
    npm(stage, 'install', '--package-lock-only', save, ...exact, '--no-audit', ...flags, '--', ...options.specs)
  }
  const tree = JSON.parse(readFileSync(join(stage, 'package-lock.json'), 'utf8').replace(/^\uFEFF/, ''))
  const packages = lockedPackages(tree)
  if (locked) verifyLock(stage, project, tree)
  return packages
}

export function auditProject(stage, severity) {
  const audit = npm(stage, 'audit', '--json', '--audit-level=' + severity, ...flags)
  const findings = npmFindings(audit)
  return { findings, status: audit.status }
}

export function installNpm(cwd) {
  return npm(cwd, 'ci', '--no-audit', '--dry-run=false', '--package-lock-only=false', ...flags).stdout.trim()
}
