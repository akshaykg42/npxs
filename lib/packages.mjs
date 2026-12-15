import { createHash } from 'node:crypto'
import { posix } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { entriesSync } from 'tar'
import { archiveKey } from './cache.mjs'
import { scanScripts } from './scripts.mjs'

const MiB = 1024 * 1024

// Bundled dependencies share their enclosing package's integrity-checked archive.
function archiveFor(path, entries) {
  let owner = path
  while (entries[owner]?.inBundle) {
    const parent = owner.lastIndexOf('/node_modules/')
    if (parent < 0) throw new Error('Missing bundle owner for ' + path)
    owner = owner.slice(0, parent)
  }
  const { resolved, integrity } = entries[owner] ?? {}
  const prefix = owner === path ? '' : path.slice(owner.length + 1) + '/'
  return { resolved, integrity, prefix }
}

export function lockedPackages(lock) {
  const root = lock.packages?.['']
  if (!root || ![2, 3].includes(lock.lockfileVersion)) throw new Error('Expected npm lockfile v2 or v3')
  const declared = new Set(['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']
    .flatMap(key => Object.keys(root[key] ?? {})))
  const packages = new Map()
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (!path) continue
    const alias = path.split('node_modules/').at(-1)
    const name = entry.name ?? alias
    const { version } = entry
    const { resolved, integrity, prefix } = archiveFor(path, lock.packages)
    if (entry.link || !resolved?.startsWith('https://registry.npmjs.org/') ||
        !/^(?:@[\w.-]+\/)?[\w.-]+$/.test(name) || !version || !integrity) {
      throw new Error('Expected a public npm registry package with integrity data at ' + path)
    }
    const direct = path === 'node_modules/' + alias && declared.has(alias)
    const id = prefix ? integrity + ':' + prefix : name + '@' + version
    const previous = packages.get(id)
    if (previous && previous.integrity !== integrity) throw new Error('Conflicting integrity for ' + id)
    packages.set(id, { name, version, direct: direct || !!previous?.direct, resolved, integrity, prefix })
  }
  return [...packages.values()]
}

async function download({ resolved, integrity }) {
  const match = /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+=*)$/.exec(integrity)
  if (!match) throw new Error('Unsupported integrity value')
  const response = await fetch(resolved, { redirect: 'error', signal: AbortSignal.timeout(30_000) })
  if (!response.ok) throw new Error('Registry HTTP ' + response.status)
  const hash = createHash(match[1])
  const chunks = []
  let size = 0
  for await (const chunk of response.body) {
    size += chunk.length
    if (size > 64 * MiB) throw new Error('Archive exceeds 64 MiB')
    hash.update(chunk)
    chunks.push(chunk)
  }
  if (hash.digest('base64') !== match[2]) throw new Error('Archive integrity mismatch')
  return Buffer.concat(chunks)
}

// Read verified bytes only. Archive paths never become filesystem paths.
function inspect(packages, bytes) {
  const files = new Map()
  const tar = gunzipSync(bytes, { maxOutputLength: 256 * MiB })
  for (const entry of entriesSync(tar, { strict: true })) {
    if (entry.type === 'Directory') continue
    const path = entry.path.slice(entry.path.indexOf('/') + 1)
    if (!['File', 'OldFile', 'ContiguousFile'].includes(entry.type) ||
        !entry.path.includes('/') || posix.normalize(path) !== path || path.startsWith('../') ||
        path.startsWith('/') || path.includes('\\')) throw new Error('Unsupported archive entry')
    if (files.has(path) || files.size >= 50_000) throw new Error('Duplicate or excessive archive entries')
    // Keep views into the tar buffer. Only decode manifests and files reached from install hooks.
    const chunks = [...entry.body]
    files.set(path, chunks.length === 1 ? chunks[0] : Buffer.concat(chunks))
  }
  return packages.flatMap(pkg => {
    const json = files.get(pkg.prefix + 'package.json')
    if (!json || json.length > MiB) throw new Error('Missing or oversized manifest for ' + pkg.name)
    const manifest = JSON.parse(new TextDecoder().decode(json))
    if (manifest?.name !== pkg.name || manifest?.version !== pkg.version) {
      throw new Error('Archive identity does not match lockfile for ' + pkg.name)
    }
    return scanScripts(pkg, manifest, files)
  })
}

export async function scanArchives(packages, cache) {
  const archives = Map.groupBy(packages, pkg => pkg.integrity)
  const pending = []
  for (const group of archives.values()) {
    const key = archiveKey(group)
    if (!cache?.has(key)) pending.push({ group, key })
  }

  const hits = archives.size - pending.length
  const concurrency = 4
  for (let i = 0; i < pending.length; i += concurrency) {
    const results = await Promise.all(pending.slice(i, i + concurrency).map(async ({ group, key }) => {
      const pkg = group[0]
      try {
        const findings = inspect(group, await download(pkg))
        if (!findings.length) cache?.add(key)
        return findings
      } catch (error) {
        throw new Error(pkg.name + '@' + pkg.version + ': ' + error.message, { cause: error })
      }
    }))
    const findings = results.flat()
    if (findings.length) return { findings, hits }
  }
  cache?.save()
  return { findings: [], hits }
}
