import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { archiveKey, openCache } from '../lib/cache.mjs'

const pkg = {
  name: 'sample', version: '1.0.0', prefix: '', integrity: 'sha512-example',
  resolved: 'https://registry.npmjs.org/sample/-/sample-1.0.0.tgz'
}

test('archive passes are specific to the locked identities and bundled contents', () => {
  const key = archiveKey([pkg])
  for (const property of Object.keys(pkg)) {
    assert.notEqual(archiveKey([{ ...pkg, [property]: 'changed' }]), key)
  }
  const child = { ...pkg, name: 'child', prefix: 'node_modules/child/' }
  assert.notEqual(archiveKey([pkg, child]), key)
  assert.equal(archiveKey([child, pkg]), archiveKey([pkg, child]))
  assert.equal(archiveKey([{ ...pkg, direct: true }]), key)
})

test('expired and future timestamps are ignored, and entries contain no package data', t => {
  const home = mkdtempSync(join(tmpdir(), 'npxs-cache-'))
  const previous = process.env.XDG_CACHE_HOME
  process.env.XDG_CACHE_HOME = home
  t.after(() => {
    if (previous === undefined) delete process.env.XDG_CACHE_HOME
    else process.env.XDG_CACHE_HOME = previous
    rmSync(home, { recursive: true, force: true })
  })

  const key = archiveKey([pkg])
  const cache = openCache()
  cache.add(key)
  cache.save()
  const file = join(home, 'npxs', 'archives-v1.json')
  assert.doesNotMatch(readFileSync(file, 'utf8'), /registry|sample|sha512/)
  assert.ok(openCache().has(key))
  for (const time of [0, Date.now() + 60_000]) {
    writeFileSync(file, JSON.stringify([[key, time]]))
    assert.equal(openCache().has(key), false)
  }
})
