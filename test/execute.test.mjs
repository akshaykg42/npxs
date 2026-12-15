import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { executeBin } from '../lib/execute.mjs'

function fixture(t, bin, name = 'example') {
  const stage = mkdtempSync(join(tmpdir(), 'npxs-exec-'))
  t.after(() => rmSync(stage, { recursive: true, force: true }))
  const root = join(stage, 'node_modules', name)
  mkdirSync(root, { recursive: true })
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name, type: 'module', bin }))
  return { stage, root, name }
}

test('runs a scoped ESM bin with literal arguments, caller cwd and a limited environment', t => {
  const pkg = fixture(t, './cli', '@sample/cli')
  const output = join(pkg.stage, 'output.json')
  const args = ['--foo', 'with spaces', '$HOME', '*', '&&', '']
  writeFileSync(join(pkg.root, 'cli'), `#!/usr/bin/env node
import { writeFileSync } from 'node:fs'
const [output, ...args] = process.argv.slice(2)
const { HOME, TMPDIR, PATH, LANG, NPXS_TEST_SECRET } = process.env
writeFileSync(output, JSON.stringify({ args, cwd: process.cwd(), HOME, TMPDIR, PATH, LANG, NPXS_TEST_SECRET }))
`)
  const original = process.env.NPXS_TEST_SECRET
  t.after(() => {
    if (original === undefined) delete process.env.NPXS_TEST_SECRET
    else process.env.NPXS_TEST_SECRET = original
  })
  process.env.NPXS_TEST_SECRET = 'fixture'
  assert.equal(executeBin({ ...pkg, bin: 'cli', args: [output, ...args] }), 0)
  const result = JSON.parse(readFileSync(output))
  assert.deepEqual(result.args, args)
  assert.equal(result.cwd, process.cwd())
  assert.equal(dirname(result.HOME), pkg.stage)
  assert.equal(result.TMPDIR, result.HOME)
  assert.equal(result.PATH, dirname(process.execPath) + ':/usr/bin:/bin')
  assert.equal(result.LANG, process.env.LANG)
  assert.equal(result.NPXS_TEST_SECRET, undefined)
})

test('selects the package-name bin by default and forwards the exit code', t => {
  const pkg = fixture(t, { other: 'other.cjs', example: 'main.mjs' })
  writeFileSync(join(pkg.root, 'main.mjs'), 'process.exitCode = 7')
  writeFileSync(join(pkg.root, 'other.cjs'), '#!/usr/bin/node\nprocess.exitCode = 8')
  assert.equal(executeBin(pkg), 7)
  assert.equal(executeBin({ ...pkg, bin: 'other' }), 8)
  assert.throws(() => executeBin({ ...pkg, bin: 'toString' }), /Unknown package bin/)
})

test('selects a single bin and rejects missing or ambiguous bin declarations', t => {
  const pkg = fixture(t, { run: 'main.js' })
  writeFileSync(join(pkg.root, 'main.js'), 'process.exitCode = 0')
  assert.equal(executeBin(pkg), 0)
  assert.throws(() => executeBin(fixture(t, undefined)), /no executable bin/)
  assert.throws(() => executeBin(fixture(t, { a: 'a.js', b: 'b.js' })), /--bin/)
})

test('rejects invalid names, manifest mismatches and files outside the selected package', t => {
  const pkg = fixture(t, 'cli.js')
  assert.throws(() => executeBin({ ...pkg, name: '../elsewhere' }), /Invalid package name/)
  writeFileSync(join(pkg.root, 'package.json'), '{"name":"unrelated","bin":"cli.js"}')
  assert.throws(() => executeBin(pkg), /name mismatch/)
  for (const path of ['../other.js', '/abs.js', 'node_modules/other/cli.js', '..\\other.js']) {
    assert.throws(() => executeBin(fixture(t, path)), /inside the selected package/)
  }
  const link = fixture(t, 'sub/cli.js')
  writeFileSync(join(link.stage, 'cli.js'), 'process.exitCode = 0')
  symlinkSync(link.stage, join(link.root, 'sub'))
  assert.throws(() => executeBin(link), /without links/)
})

test('declines native, shell and custom interpreter commands', t => {
  const pkg = fixture(t, 'tool')
  for (const header of ['binary', '#!/bin/sh', '#!/usr/bin/env node --no-warnings']) {
    writeFileSync(join(pkg.root, 'tool'), header)
    assert.throws(() => executeBin(pkg), /Only Node.js bins/)
  }
})
