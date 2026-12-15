import { test } from 'node:test'
import assert from 'node:assert/strict'
import { scanScripts } from '../lib/scripts.mjs'

const pkg = { name: 'example', version: '1.0.0', direct: false }
function scan(scripts, files = {}) {
  const bytes = new Map(Object.entries(files).map(([path, text]) => [path, Buffer.from(text)]))
  return scanScripts(pkg, { scripts }, bytes)
}

test('a download piped to an interpreter identifies the affected hook and package', () => {
  const [finding] = scan({ preinstall: 'curl <fixture> | bash' })
  assert.deepEqual(finding, {
    ...pkg, source: 'scripts', kind: 'script', severity: 'high',
    message: 'preinstall contains download combined with dynamic execution'
  })
})

test('follows an npm script alias, local entry and relative imports without looping', () => {
  const findings = scan({
    install: 'npm run bootstrap', bootstrap: 'node ./scripts/setup.js && npm run bootstrap'
  }, {
    'scripts/setup.js': "import './utils/inspect.mjs'",
    'scripts/utils/inspect.mjs': "require('../setup'); eval(atob(''))"
  })
  assert.equal(findings.length, 1)
  assert.match(findings[0].message, /^install contains encoded data/)
})

test('correlates sensitive access and networking reachable from the same hook', () => {
  const [finding] = scan({
    postinstall: 'npm run-script check', precheck: 'sh scripts/check.sh', check: 'node report'
  }, {
    'scripts/check.sh': '# .npmrc',
    'report.js': 'fetch()'
  })
  assert.match(finding.message, /^postinstall contains sensitive credentials/)
  assert.doesNotMatch(finding.message, /\.npmrc/)
})

test('leaves ordinary downloads, native builds and unrelated scripts alone', () => {
  assert.deepEqual(scan({
    preinstall: 'node-gyp rebuild',
    install: './download.sh',
    postinstall: 'node check.cjs',
    test: 'node fixture.js'
  }, {
    'download.sh': 'wget https://example.invalid/fixture',
    'check.cjs': 'if (process.env.NPM_TOKEN) console.log("set")',
    'fixture.js': 'eval(atob(""))'
  }), [])
  assert.deepEqual(scanScripts(pkg, {}), [])
})

test('fails closed on reachable oversized files and excessive alias chains', () => {
  assert.throws(() => scan({ install: 'node setup.js' }, { 'setup.js': Buffer.alloc(1024 * 1024 + 1) }), /limits/)
  const scripts = { install: 'npm run hook0' }
  for (let i = 0; i < 70; i++) scripts['hook' + i] = 'npm run hook' + (i + 1)
  assert.throws(() => scan(scripts), /limits/)
})

test('recognizes environment prefixes, npm flags and non-JS file extensions', () => {
  for (const install of ['NODE_ENV=production node setup.ts', 'npm run --silent setup', './setup.ts']) {
    const results = scan({ install, setup: 'node setup.ts' }, { 'setup.ts': 'eval(atob(""))' })
    assert.equal(results.length, 1, install)
  }
})

test('large unrelated sources do not consume the hook budget', () => {
  const files = { 'unrelated.js': Buffer.alloc(9 * 1024 * 1024), 'setup.js': 'console.log("setup")' }
  assert.deepEqual(scan({ install: 'node setup.js' }, files), [])
})

test('does not mistake literal log messages for code', () => {
  const literal = 'console.log("To use fetch() with a private registry, check .npmrc.")'
  assert.deepEqual(scan({ install: 'node setup.js' }, { 'setup.js': literal }), [])
  const findings = scan({ install: 'node setup.js' }, { 'setup.js': literal + '\neval(atob(""))' })
  assert.equal(findings.length, 1)
})
