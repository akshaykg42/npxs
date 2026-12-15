#!/usr/bin/env node
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { blocked } from './lib/check.mjs'
import { executeBin } from './lib/execute.mjs'
import { detectManager, installManager, resolveManager } from './lib/managers.mjs'
import { installNpm, resolveNpm } from './lib/npm.mjs'
import { parseOptions, usage } from './lib/options.mjs'
import { createOutput } from './lib/output.mjs'
import { transactionalInstall } from './lib/transaction.mjs'
import { scanTypos } from './lib/typos.mjs'

const read = path => readFileSync(path, 'utf8')
const readLock = path => existsSync(path) ? read(path) : null

function requestedPackage(spec) {
  const match = /^((?:@[\w.-]+\/)?[a-z0-9][\w.-]*)(?:@[\w.*^~<>=| +\-]+)?$/i.exec(spec)
  if (!match) throw new Error('Expected registry package names with optional versions or tags')
  return { name: match[1], direct: true }
}

async function execute(stage, name, options, out, details) {
  details.manager = 'npm'
  const project = { name: 'npxs-temporary-exec', private: true }
  writeFileSync(join(stage, 'package.json'), JSON.stringify(project))
  const packages = resolveNpm({stage, project, locked: false, options})
  if (await blocked(stage, packages, options, out, details)) return 1
  const target = packages.find(pkg => pkg.name === name && pkg.direct)
  if (!target) throw new Error('Requested package missing from the checked tree')
  out.log('Running ' + name + '@' + target.version + ' grants code access to your files and network.')
  if (!options.yes) {
    if (!process.stdin.isTTY) throw new Error('Pass --yes to approve execution in a noninteractive terminal')
    const prompt = createInterface({ input: process.stdin, output: process.stderr })
    try {
      if (!/^y(es)?$/i.test((await prompt.question('Run this program? [y/N] ')).trim())) {
        throw new Error('Execution cancelled')
      }
    } finally {
      prompt.close()
    }
  }
  installNpm(stage)
  return executeBin({stage, name, bin: options.bin, args: options.args})
}

async function projectCommand(stage, options, out, details) {
  const cwd = process.cwd()
  const scanning = options.command === 'scan'
  const original = read('package.json')
  const project = JSON.parse(original.replace(/^\uFEFF/, ''))
  if (project.workspaces || existsSync('npm-shrinkwrap.json') || existsSync('.npmrc')) {
    throw new Error('Workspaces, shrinkwrap and project .npmrc files are unsupported')
  }
  const manager = detectManager(cwd, options.manager)
  const { name, lockName } = manager
  details.manager = name
  if (options.prod && name !== 'npm') throw new Error('--save-prod is only supported with npm')
  const previousLock = readLock(lockName)
  writeFileSync(join(stage, 'package.json'), original)
  if (previousLock !== null) writeFileSync(join(stage, lockName), previousLock)
  const locked = scanning && previousLock !== null
  if (scanning && !locked && name === 'npm') out.log('No lockfile found. Resolving a temporary dependency tree.')
  const packages = name === 'npm'
    ? resolveNpm({stage, project, locked, options})
    : await resolveManager({stage, cwd, manager, scanning, specs: options.specs, dev: options.dev, exact: options.exact})
  if (await blocked(stage, packages, options, out, details)) return 1

  if (read('package.json') !== original || readLock(lockName) !== previousLock) {
    throw new Error('Project files changed during scan')
  }
  if (scanning) {
    out.log('Scan passed. Project files unchanged.')
    return 0
  }
  out.log('Checks passed. Installing the verified lockfile with scripts disabled.')
  const result = transactionalInstall({
    cwd, lockName, lock: read(join(stage, lockName)),
    manifest: options.specs.length ? read(join(stage, 'package.json')) : original,
    install: () => name === 'npm' ? installNpm(cwd) : installManager({cwd, manager})
  })
  if (result) out.log(result)
  return 0
}

async function run(options, out, details) {
  const requested = options.specs.map(requestedPackage)
  if (out.report(scanTypos(requested), options.severity)) return 1
  const stage = mkdtempSync(join(tmpdir(), 'npxs-'))
  try {
    if (options.command === 'exec') return await execute(stage, requested[0].name, options, out, details)
    return await projectCommand(stage, options, out, details)
  } finally {
    rmSync(stage, { recursive: true, force: true })
  }
}

const argv = process.argv.slice(2)
const details = {}
let out
try {
  const options = parseOptions(argv)
  if (options.help) console.log(usage)
  else if (options.version) console.log(JSON.parse(read(new URL('./package.json', import.meta.url))).version)
  else {
    out = createOutput(options)
    process.exitCode = await run(options, out, details)
    out.finish(process.exitCode, details)
  }
} catch (error) {
  out ??= createOutput({json: argv.includes('--json'), command: argv[0]})
  out.finish(2, { ...details, error })
  process.exitCode = 2
}
