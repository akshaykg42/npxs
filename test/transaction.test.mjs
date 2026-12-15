import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync,
  renameSync, rmSync, symlinkSync, writeFileSync
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { transactionalInstall } from '../lib/transaction.mjs'

function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'npxs-transaction-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const path = file => join(cwd, file)
  const read = file => readFileSync(path(file), 'utf8')
  const run = (install, lockName) => transactionalInstall({
    cwd, manifest: 'proposed', lock: 'resolved', lockName, install
  })
  writeFileSync(path('package.json'), 'original', { mode: 0o600 })
  return { path, read, run }
}

test('failure restores the original files and dependency directory by rename', t => {
  const { path, read, run } = fixture(t)
  writeFileSync(path('package-lock.json'), 'locked')
  mkdirSync(path('node_modules'))
  writeFileSync(path('node_modules/old'), 'original dependency')
  const old = lstatSync(path('node_modules')).ino
  const failure = new Error('install failed')
  assert.throws(() => run(() => {
    assert.equal(read('package.json'), 'proposed')
    assert.equal(read('package-lock.json'), 'resolved')
    mkdirSync(path('node_modules'))
    writeFileSync(path('node_modules/partial'), 'unfinished')
    throw failure
  }), error => error === failure)
  assert.equal(read('package.json'), 'original')
  assert.equal(read('package-lock.json'), 'locked')
  assert.equal(lstatSync(path('node_modules')).ino, old)
  assert.equal(read('node_modules/old'), 'original dependency')
  assert.ok(!existsSync(path('node_modules/partial')))
  assert.ok(!existsSync(path('.npxs-transaction')))
})

test('success replaces the chosen lockfile, preserves permissions and returns the callback result', t => {
  const { path, read, run } = fixture(t)
  writeFileSync(path('yarn.lock'), 'old')
  writeFileSync(path('package-lock.json'), 'other')
  mkdirSync(path('node_modules'))
  const result = run(() => {
    mkdirSync(path('node_modules'))
    writeFileSync(path('node_modules/added'), 'installed')
    return 'ok'
  }, 'yarn.lock')
  assert.equal(result, 'ok')
  assert.equal(read('package.json'), 'proposed')
  assert.equal(lstatSync(path('package.json')).mode & 0o777, 0o600)
  assert.equal(read('yarn.lock'), 'resolved')
  assert.equal(read('package-lock.json'), 'other')
  assert.equal(read('node_modules/added'), 'installed')
  assert.ok(!existsSync(path('.npxs-transaction')))
})

test('failed first install removes a new lockfile and new node_modules', t => {
  const { path, read, run } = fixture(t)
  assert.throws(() => run(() => {
    mkdirSync(path('node_modules'))
    throw new Error('failed')
  }, 'pnpm-lock.yaml'), /failed/)
  assert.equal(read('package.json'), 'original')
  assert.ok(!existsSync(path('pnpm-lock.yaml')))
  assert.ok(!existsSync(path('node_modules')))
})

test('a linked node_modules tree is restored on failure and detached on success', t => {
  const { path, read, run } = fixture(t)
  mkdirSync(path('shared'))
  writeFileSync(path('shared/original'), 'untouched')
  symlinkSync('shared', path('node_modules'))
  assert.throws(() => run(() => {
    mkdirSync(path('node_modules'))
    throw new Error('failed')
  }), /failed/)
  assert.equal(readlinkSync(path('node_modules')), 'shared')
  run(() => mkdirSync(path('node_modules')))
  assert.equal(read('shared/original'), 'untouched')
  assert.ok(lstatSync(path('node_modules')).isDirectory())
})

test('preparation rejects file symlinks, invalid lock paths and unfinished transactions', t => {
  const { path, read, run } = fixture(t)
  const unexpected = () => assert.fail('must not install')
  assert.throws(() => run(unexpected, '../yarn.lock'), /Invalid/)
  symlinkSync('missing', path('package-lock.json'))
  assert.throws(() => run(unexpected), /regular file/)
  assert.equal(readlinkSync(path('package-lock.json')), 'missing')
  assert.ok(!existsSync(path('missing')))
  renameSync(path('package.json'), path('target'))
  symlinkSync('target', path('package.json'))
  assert.throws(() => run(unexpected), /regular file at package.json/)
  assert.equal(read('target'), 'original')
  mkdirSync(path('.npxs-transaction'))
  assert.throws(() => run(unexpected), /unfinished transaction/)
  assert.ok(existsSync(path('.npxs-transaction')))
})

test('a failed restoration preserves backups and still restores unrelated files', t => {
  const { path, read, run } = fixture(t)
  mkdirSync(path('node_modules'))
  writeFileSync(path('node_modules/old'), 'original dependency')
  assert.throws(() => run(() => {
    mkdirSync(path('node_modules'))
    // Simulate a filesystem conflict when moving the partial tree aside.
    writeFileSync(path('.npxs-transaction/partial-node_modules'), 'occupied')
    throw new Error('installation failed')
  }), /installation failed.*Recovery incomplete.*\.npxs-transaction/)
  assert.equal(read('.npxs-transaction/original-node_modules/old'), 'original dependency')
  assert.equal(read('package.json'), 'original')
  assert.ok(!existsSync(path('package-lock.json')))
})
