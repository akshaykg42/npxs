import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import classic from '@yarnpkg/lockfile'
import jsonc from 'jsonc-parser'
import semver from 'semver'
import { parse as yaml } from 'yaml'

const locks = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml', yarn: 'yarn.lock', bun: 'bun.lock' }
const registry = 'https://registry.npmjs.org'
const groups = ['dependencies', 'devDependencies', 'optionalDependencies']
const packageName = /^(?:@[\w.-]+\/)?[a-zA-Z0-9][\w.-]*$/

function read(cwd, file) {
  return readFileSync(join(cwd, file), 'utf8').replace(/^\uFEFF/, '')
}

export function detectManager(cwd, requested = 'auto') {
  const found = Object.keys(locks).filter(name => existsSync(join(cwd, locks[name])))
  if (existsSync(join(cwd, 'bun.lockb')) && !found.includes('bun')) {
    throw new Error('Convert binary bun.lockb to a text bun.lock before scanning')
  }
  let name = requested
  if (name === 'auto') {
    if (found.length > 1) throw new Error('Multiple lockfiles found. Select a package manager explicitly.')
    const declared = existsSync(join(cwd, 'package.json')) && JSON.parse(read(cwd, 'package.json')).packageManager
    name = found[0] ?? (declared ? declared.split('@')[0] : 'npm')
  }
  if (!Object.hasOwn(locks, name)) throw new Error('Unsupported package manager: ' + name)
  return { name, lockName: locks[name] }
}

function entries(object) {
  if (!object || typeof object !== 'object' || Array.isArray(object)) throw new Error('Invalid lockfile mapping')
  return Object.entries(object)
}

function split(spec) {
  const at = spec.indexOf('@', 1)
  return at < 0 ? [spec, ''] : [spec.slice(0, at), spec.slice(at + 1)]
}

function selector(alias, spec) {
  if (typeof spec !== 'string' || !packageName.test(alias)) throw new Error('Invalid dependency: ' + alias)
  const value = spec.replace(/^npm:/, '')
  const [name, range] = spec.startsWith('npm:') && value.includes('@') ? split(value) : [alias, value]
  if (!packageName.test(name) || (!semver.validRange(range) && !/^[a-zA-Z][\w.-]*$/.test(range))) {
    throw new Error('Expected a public npm dependency for ' + alias)
  }
  return { name, range }
}

function satisfies(pkg, alias, spec) {
  const { name, range } = selector(alias, spec)
  return pkg?.name === name && (!semver.validRange(range) || semver.satisfies(pkg.version, range))
}

function checkRoot(project, root, keys = groups) {
  for (const key of keys) {
    if (!isDeepStrictEqual(project[key] ?? {}, { ...root[key] })) {
      throw new Error('Update lockfile to match package.json (' + key + ')')
    }
  }
}

function archive(name, version, integrity, source) {
  if (!packageName.test(name) || !semver.valid(version) || typeof integrity !== 'string' ||
      !/^(sha1|sha256|sha384|sha512)-[A-Za-z0-9+/]+=*$/.test(integrity)) {
    throw new Error('Expected an exact public npm package and integrity for ' + name)
  }
  const resolved = registry + '/' + name + '/-/' + name.split('/').at(-1) + '-' + version + '.tgz'
  if (source !== undefined && source !== resolved) throw new Error('Unsupported archive source for ' + name)
  return { name, version, direct: false, integrity, resolved, prefix: '' }
}

function pnpmPackages(text, project) {
  const lock = yaml(text, { maxAliasCount: 0 })
  const root = lock?.importers?.['.']
  if (Number(lock?.lockfileVersion) !== 9 || !root || entries(lock.importers).length !== 1 ||
      lock.patchedDependencies || lock.overrides) throw new Error('Expected a single-project pnpm lockfile v9')
  entries(root)
  const packages = new Map()
  for (const [id, entry] of entries(lock.packages ?? {})) {
    const [name, version] = split(id)
    const source = entry.resolution
    if (source?.type || source?.directory || source?.repo) throw new Error('Unsupported resolution for ' + id)
    packages.set(id, archive(name, version, source?.integrity, source?.tarball))
  }

  const snapshots = lock.snapshots ?? {}
  function lookup(alias, ref) {
    if (typeof ref !== 'string') throw new Error('Invalid pnpm dependency: ' + alias)
    const base = ref.split('(')[0]
    const id = base.includes('@') ? ref : alias + '@' + ref
    const pkg = packages.get(id.split('(')[0])
    if (!pkg || !Object.hasOwn(snapshots, id)) throw new Error('Missing pnpm package or snapshot: ' + id)
    return pkg
  }
  for (const [id, snapshot] of entries(snapshots)) {
    if (!packages.has(id.split('(')[0])) throw new Error('Missing pnpm package: ' + id)
    for (const key of ['dependencies', 'optionalDependencies']) {
      for (const [alias, ref] of entries(snapshot[key] ?? {})) lookup(alias, ref)
    }
  }
  const declared = {}
  for (const key of groups) {
    declared[key] = Object.fromEntries(entries(root[key] ?? {}).map(([alias, dep]) => {
      const pkg = lookup(alias, dep.version)
      if (!satisfies(pkg, alias, dep.specifier)) throw new Error('Stale pnpm lockfile for ' + alias)
      pkg.direct = true
      return [alias, dep.specifier]
    }))
  }
  if (project) {
    // With autoInstallPeers, pnpm records standalone root peers as dependencies.
    const dependencies = { ...project.dependencies }
    for (const [name, range] of entries(project.peerDependencies ?? {})) {
      if (!groups.some(key => Object.hasOwn(project[key] ?? {}, name)) &&
          lock.settings?.autoInstallPeers !== false && !project.peerDependenciesMeta?.[name]?.optional) {
        dependencies[name] = range
      }
    }
    checkRoot({ ...project, dependencies }, declared)
  }
  return [...packages.values()]
}

function bunPackages(text, project) {
  const errors = []
  // JSONC permits trailing commas. Reject duplicate keys instead of dropping dependencies.
  const keys = []
  jsonc.visit(text, {
    onObjectBegin: () => keys.push(new Set()),
    onObjectEnd: () => keys.pop(),
    onObjectProperty: key => {
      if (key === '__proto__' || keys.at(-1).has(key)) throw new Error('Invalid or duplicate Bun key: ' + key)
      keys.at(-1).add(key)
    }
  }, { allowTrailingComma: true })
  const lock = jsonc.parse(text, errors, { allowTrailingComma: true })
  const root = lock?.workspaces?.['']
  if (errors.length || ![0, 1].includes(lock?.lockfileVersion) || !root || entries(lock.workspaces).length !== 1 ||
      lock.patchedDependencies || lock.overrides) throw new Error('Expected a single-project text bun.lock')
  entries(root)
  const fields = [...groups, 'peerDependencies']
  if (project) checkRoot(project, root, fields)
  const packages = new Map()
  const nodes = entries(lock.packages)
  for (const [path, tuple] of nodes) {
    if (!path || path.split('/').some(part => !/^@?[\w.-]+$/.test(part) || part === '.' || part === '..') ||
        !Array.isArray(tuple) || tuple.length !== 4 || typeof tuple[1] !== 'string') {
      throw new Error('Invalid Bun package: ' + path)
    }
    const [name, version] = split(tuple[0])
    entries(tuple[2])
    packages.set(path, archive(name, version, tuple[3], tuple[1] || undefined))
  }
  function check(owner, declarations) {
    for (const [alias, spec] of entries(declarations ?? {})) {
      let base = owner
      let pkg
      while (base && !pkg) {
        pkg = packages.get(base + '/' + alias)
        base = base.replace(/(?:^|\/)(?:@[^/]+\/)?[^/]+$/, '')
      }
      pkg ??= packages.get(alias)
      if (!satisfies(pkg, alias, spec)) throw new Error('Missing or stale Bun dependency: ' + alias)
      if (!owner) pkg.direct = true
    }
  }
  for (const key of fields) check('', root[key])
  for (const [path, [, , info]] of nodes) {
    check(path, info.dependencies)
    check(path, info.optionalDependencies)
  }
  return [...packages.values()]
}

async function berryArchive(name, version, fetchFn) {
  // Berry's checksum describes a Yarn ZIP, not the registry tarball.
  const url = registry + '/' + name.replace('/', '%2F') + '/' + version
  const response = await fetchFn(url, { redirect: 'error', signal: AbortSignal.timeout(15_000) })
  if (!response.ok) throw new Error('Registry metadata HTTP ' + response.status + ' for ' + name)
  const data = await response.json()
  if (data.name !== name || data.version !== version || !data.dist?.tarball) {
    throw new Error('Registry identity mismatch for ' + name)
  }
  return archive(name, version, data.dist.integrity, data.dist.tarball)
}

async function yarnPackages(text, project, fetchFn) {
  const berry = /^__metadata:/m.test(text)
  const parsed = berry ? yaml(text, { maxAliasCount: 0 }) : classic.parse(text)
  if (berry ? !Number.isInteger(parsed.__metadata?.version) : parsed.type !== 'success' || !/^# yarn lockfile v1$/m.test(text)) {
    throw new Error('Invalid Yarn lockfile')
  }
  const declarations = new Map()
  const packages = new Map()
  const edges = []
  let workspace
  for (const [key, entry] of entries(berry ? parsed : parsed.object)) {
    if (key === '__metadata' && berry) continue
    if (berry && entry.resolution?.endsWith('@workspace:.') && key === entry.resolution) {
      if (workspace) throw new Error('Expected a single Yarn project')
      workspace = entry
      continue
    }
    const [alias, spec] = split(key.split(', ')[0])
    const { name } = selector(alias, spec)
    const { version } = entry
    const id = name + '@' + version
    let pkg
    if (berry) {
      if (entry.resolution !== name + '@npm:' + version || !semver.valid(version)) {
        throw new Error('Expected an exact npm resolution for ' + key)
      }
      pkg = packages.get(id) ?? { name, version, direct: false }
      packages.set(id, pkg)
    } else {
      const [url, sha] = entry.resolved.split('#')
      const integrity = entry.integrity ?? (/^[0-9a-f]{40}$/i.test(sha) && 'sha1-' + Buffer.from(sha, 'hex').toString('base64'))
      pkg = archive(name, version, integrity, url.replace(/^https:\/\/registry\.yarnpkg\.com\//, registry + '/'))
      packages.set(key, pkg)
    }
    for (const descriptor of berry ? key.split(', ') : [key]) {
      const [alias, spec] = split(descriptor)
      if (!satisfies(pkg, alias, spec)) throw new Error('Stale Yarn resolution: ' + descriptor)
      declarations.set(descriptor.replace('@npm:', '@'), pkg)
    }
    for (const field of ['dependencies', 'optionalDependencies']) edges.push(...entries(entry[field] ?? {}))
  }
  function lookup([alias, spec]) {
    const key = alias + '@' + spec.replace(/^npm:/, '')
    const pkg = declarations.get(key)
    if (!pkg) throw new Error('Missing Yarn resolution: ' + key)
    return pkg
  }
  if (workspace) {
    // Berry combines the root's production, development and optional dependencies.
    const declared = Object.assign({}, ...groups.map(field => project[field]))
    const normalize = deps => Object.fromEntries(entries(deps).map(([name, spec]) => [name, spec.replace(/^npm:/, '')]))
    if (!isDeepStrictEqual(normalize(declared), normalize(workspace.dependencies ?? {}))) {
      throw new Error('Update yarn.lock to match package.json')
    }
  }
  for (const edge of edges) lookup(edge)
  for (const field of groups) {
    for (const dep of entries(project[field] ?? {})) lookup(dep).direct = true
  }
  const result = [...packages.values()]
  if (berry) {
    for (let i = 0; i < result.length; i += 6) {
      await Promise.all(result.slice(i, i + 6).map(async (pkg, offset) => {
        const metadata = await berryArchive(pkg.name, pkg.version, fetchFn)
        result[i + offset] = { ...metadata, direct: pkg.direct }
      }))
    }
  }
  return result
}

function checkInstall(cwd, name, project) {
  if (name !== 'pnpm' && name !== 'bun') throw new Error('Yarn is supported for lockfile scans only')
  if (project.workspaces || project.pnpm || project.overrides || project.resolutions ||
      project.patchedDependencies || project.devEngines?.runtime) {
    throw new Error('Unsupported workspace, dependency override or runtime configuration')
  }
  for (const key of [...groups, 'peerDependencies']) {
    for (const [alias, spec] of entries(project[key] ?? {})) selector(alias, spec)
  }
  const files = name === 'pnpm'
    ? ['.npmrc', 'pnpm-workspace.yaml', '.pnpmfile.cjs', '.pnpmfile.mjs', '.pnpmfile.js']
    : ['.npmrc', 'bunfig.toml', 'bun.lockb']
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    const config = files.find(file => existsSync(join(dir, file)))
    if (config) throw new Error('Unsupported package manager configuration: ' + config)
    if (existsSync(join(dir, 'package.json')) && JSON.parse(read(dir, 'package.json')).workspaces) {
      throw new Error('Workspace installations are unsupported')
    }
    if (dir === dirname(dir)) break
  }
}

function run(cwd, name, args) {
  const result = spawnSync(name, args, {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, COREPACK_ENABLE_PROJECT_SPEC: '0', COREPACK_ENABLE_AUTO_PIN: '0',
      pnpm_config_pm_on_fail: 'ignore', npm_config_manage_package_manager_versions: 'false' }
  })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(name + ' ' + args[0] + ' failed')
  return result.stdout
}

function invoke(cwd, name, frozen, specs = [], dev, exact) {
  const pnpm = name === 'pnpm'
  const minimum = pnpm ? '10.0.0' : '1.2.0'
  if (!semver.satisfies(run(cwd, name, ['--version']).trim(), '>=' + minimum)) {
    throw new Error('Use ' + name + ' ' + minimum + ' or newer')
  }
  const args = [specs.length ? 'add' : 'install', '--ignore-scripts', '--registry=' + registry]
  if (pnpm) args.push('--ignore-workspace', '--ignore-pnpmfile', '--config.manage-package-manager-versions=false')
  else args.push('--config=/dev/null', '--no-env-file', '--save-text-lockfile')
  if (frozen) args.push('--frozen-lockfile')
  else {
    args.push('--lockfile-only')
    if (pnpm && !specs.length) args.push('--no-frozen-lockfile')
    if (specs.length && dev) args.push(pnpm ? '--save-dev' : '--dev')
    if (specs.length && exact) args.push(pnpm ? '--save-exact' : '--exact')
  }
  return run(cwd, name, [...args, ...specs])
}

export async function resolveManager({ cwd, stage, manager, specs = [], dev, exact, scanning, fetchFn = fetch }) {
  const { name, lockName } = manager
  const parse = { pnpm: pnpmPackages, bun: bunPackages, yarn: yarnPackages }[name]
  if (!parse || locks[name] !== lockName) throw new Error('Unsupported package manager: ' + name)
  const manifest = () => JSON.parse(read(stage, 'package.json'))
  if (!scanning) {
    const project = manifest()
    checkInstall(cwd ?? stage, name, project)
    if (cwd && cwd !== stage) checkInstall(stage, name, project)
    for (const spec of specs) selector(...split(spec))
    // Reject unsupported sources in an existing lock before a manager can act on it.
    if (existsSync(join(stage, lockName))) parse(read(stage, lockName))
    invoke(stage, name, false, specs, dev, exact)
  }
  if (!existsSync(join(stage, lockName))) throw new Error('Expected an existing ' + lockName)
  const packages = await parse(read(stage, lockName), manifest(), fetchFn)
  const unique = new Map()
  for (const pkg of packages) {
    const key = pkg.name + '@' + pkg.version
    const previous = unique.get(key)
    if (previous && previous.integrity !== pkg.integrity) throw new Error('Conflicting integrity for ' + key)
    if (!previous || pkg.direct) unique.set(key, pkg)
  }
  return [...unique.values()]
}

export function installManager({ cwd, manager }) {
  checkInstall(cwd, manager.name, JSON.parse(read(cwd, 'package.json')))
  return invoke(cwd, manager.name, true)
}
