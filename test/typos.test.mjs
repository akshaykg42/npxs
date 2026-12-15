import assert from 'node:assert/strict'
import { test } from 'node:test'
import { scanTypos } from '../lib/typos.mjs'

const pkg = name => ({ name, version: '1.2.3', direct: false })

test('reports adjacent swaps, single edits and lookalike spellings', () => {
  for (const [name, target] of [
    ['lodahs', 'lodash'], ['expres', 'express'], ['reacct', 'react'],
    ['axois', 'axios'], ['typoscript', 'typescript'], ['react_dom', 'react-dom'],
    ['l0dash', 'lodash'], ['nmp', 'npm'], ['vitee', 'vite']
  ]) {
    const findings = scanTypos([pkg(name)])
    assert.equal(findings.length, 1, name)
    assert.ok(findings[0].message.includes(`"${target}"`), name)
  }
})

test('compares both parts of a scoped name and keeps dependency details', () => {
  const packages = [
    { ...pkg('@baebl/core'), direct: true },
    pkg('@babel/preset-raect')
  ]
  const findings = scanTypos(packages)
  assert.equal(findings.length, 2)
  for (const [i, { message, ...finding }] of findings.entries()) {
    assert.deepEqual(finding, { ...packages[i], source: 'name', kind: 'typo', severity: 'high' })
    assert.ok(message.includes(i === 0 ? '@babel/core' : '@babel/preset-react'))
  }
})

test('does not flag recognized siblings, unrelated scopes or arbitrary short edits', () => {
  const names = [
    'react', 'preact', 'react-dom', 'mysql2', 'vitest', 'bcryptjs', 'react-scripts',
    '@types/react', '@company/react', '@company/reacct', '@babel/generator',
    'mssql', 'scrypt', 'tslint', 'jslint', 'text', 'just', 'vote', 'npx', 'ws'
  ]
  assert.deepEqual(scanTypos(names.map(pkg)), [])
})
