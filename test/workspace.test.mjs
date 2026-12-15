import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

test('real npm ci stays in the scanned project even under a workspace root', t => {
  const parent = mkdtempSync(join(tmpdir(), 'npxs-parent-'))
  t.after(() => rmSync(parent, { recursive: true, force: true }))
  const cwd = join(parent, 'child')
  mkdirSync(cwd)
  writeFileSync(join(parent, 'package.json'), '{"name":"parent","private":true,"workspaces":["child"]}')
  writeFileSync(join(cwd, 'package.json'), '{"name":"child","version":"1.0.0"}')
  const sentinel = join(parent, 'node_modules', 'existing')
  mkdirSync(sentinel, { recursive: true })
  const run = spawnSync(process.execPath, [fileURLToPath(new URL('../npxs.mjs', import.meta.url)), 'install'], {
    cwd, encoding: 'utf8', env: {
      PATH: process.env.PATH, HOME: parent, npm_config_update_notifier: 'false', npm_config_fetch_retries: '0',
      npm_config_registry: 'http://127.0.0.1:1'
    }
  })
  assert.ifError(run.error)
  assert.equal(run.status, 0, run.stderr)
  assert.equal(existsSync(sentinel), true)
  assert.equal(existsSync(join(cwd, 'package-lock.json')), true)
  assert.equal(existsSync(join(parent, 'package-lock.json')), false)
})
