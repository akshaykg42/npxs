import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join } from 'node:path'

const lifetime = 7 * 24 * 60 * 60 * 1000
const capacity = 10_000

// A rule edit or a change to the pinned archive parser invalidates previous passes.
const rules = createHash('sha256')
for (const file of ['./scripts.mjs', './packages.mjs', '../package.json']) {
  rules.update(readFileSync(new URL(file, import.meta.url)))
}

export function archiveKey(group) {
  const identities = group.map(({ name, version, prefix, resolved, integrity }) =>
    JSON.stringify([name, version, prefix, resolved, integrity]))
  return rules.copy().update(JSON.stringify(identities.sort())).digest('hex')
}

function load(file) {
  try {
    const stats = statSync(file)
    if (!stats.isFile() || stats.size > 1024 * 1024) return new Map()
    const now = Date.now()
    const rows = JSON.parse(readFileSync(file, 'utf8'))
    return new Map(rows.filter(([key, time]) => /^[a-f0-9]{64}$/.test(key) &&
      Number.isSafeInteger(time) && time <= now && time > now - lifetime))
  } catch {
    return new Map()
  }
}

export function openCache() {
  const base = process.env.XDG_CACHE_HOME
  const directory = join(base && isAbsolute(base) ? base : join(homedir(), '.cache'), 'npxs')
  const file = join(directory, 'archives-v1.json')
  const passed = load(file)
  let dirty = false
  return {
    has(key) { return passed.has(key) },
    add(key) {
      passed.set(key, Date.now())
      dirty = true
    },
    save() {
      if (!dirty) return
      const temp = file + '.' + randomUUID()
      try {
        mkdirSync(directory, { recursive: true, mode: 0o700 })
        writeFileSync(temp, JSON.stringify([...passed].slice(-capacity)), { flag: 'wx', mode: 0o600 })
        renameSync(temp, file)
      } catch {
        // A read-only home or a concurrent writer must never change a scan decision.
        try { rmSync(temp, { force: true }) } catch {}
      }
    }
  }
}
