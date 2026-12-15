import { existsSync, readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { levels } from './policy.mjs'

export const usage = [
  'Usage: npxs scan [options]',
  '       npxs install [-D] [-E] [package[@version] ...] [options]',
  '       npxs exec [--yes] [--bin NAME] package[@version] [-- arguments...]',
  '',
  '--severity LEVEL     info, low, moderate, high or critical (default)',
  '--manager NAME       auto, npm, pnpm, bun or yarn (scan only for Yarn)',
  '--reputation MODE    warn (default), block or off',
  '--min-age-days N     flag versions younger than N days (default 7)',
  '--color MODE         auto, always or never',
  '--json               machine-readable scan or install result',
  '--no-cache           bypass cached archive inspections',
  '-D, --save-dev       add a development dependency',
  '-E, --save-exact     pin the requested version',
  '-v, --version        print the scanner version',
  '',
  'Uses public npm and OSV. Only run trusted programs with exec.',
].join('\n')

const defaults = { severity: 'critical', reputation: 'warn', minAgeDays: 7, cache: true, color: 'auto' }

function validate(settings) {
  if (!levels.includes(settings.severity)) throw new Error(usage)
  if (!['off', 'warn', 'block'].includes(settings.reputation)) throw new Error('Invalid reputation mode')
  if (!Number.isSafeInteger(settings.minAgeDays) || settings.minAgeDays < 0) {
    throw new Error('Expected a non-negative integer for minAgeDays')
  }
  if (typeof settings.cache !== 'boolean') throw new Error('Expected a boolean cache setting')
  if (!['auto', 'always', 'never'].includes(settings.color)) throw new Error('Invalid color mode')
}

function projectSettings() {
  if (!existsSync('.npxsrc')) return defaults
  const data = JSON.parse(readFileSync('.npxsrc', 'utf8'))
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Expected a JSON object in .npxsrc')
  for (const key of Object.keys(data)) {
    if (!Object.hasOwn(defaults, key)) throw new Error('Unknown .npxsrc setting ' + key)
  }
  const settings = { ...defaults, ...data }
  validate(settings)
  return settings
}

export function parseOptions(argv) {
  const end = argv.indexOf('--')
  const { values, positionals: [command, ...specs] } = parseArgs({
    args: end < 0 ? argv : argv.slice(0, end), allowPositionals: true,
    options: {
      severity: { type: 'string' }, manager: { type: 'string' },
      'no-cache': { type: 'boolean' }, color: { type: 'string' },
      'min-age-days': { type: 'string' }, reputation: { type: 'string' },
      'save-dev': { type: 'boolean', short: 'D' }, 'save-exact': { type: 'boolean', short: 'E' },
      'save-prod': { type: 'boolean', short: 'P' }, save: { type: 'boolean', short: 'S' },
      json: { type: 'boolean' }, yes: { type: 'boolean', short: 'y' }, bin: { type: 'string' },
      version: { type: 'boolean', short: 'v' }, help: { type: 'boolean', short: 'h' }
    }
  })
  if (values.help || values.version) return values
  if (!['scan', 'install', 'exec'].includes(command)) throw new Error(usage)
  const exec = command === 'exec'
  if (!exec && (end >= 0 || values.yes || values.bin !== undefined)) throw new Error(usage)
  if (command === 'scan' && specs.length || exec && specs.length !== 1) throw new Error(usage)
  if (exec && (values.json || values.manager)) throw new Error('exec only supports npm and human-readable output')
  const dev = !!values['save-dev']
  const exact = !!values['save-exact']
  if (dev && values['save-prod']) throw new Error('Choose either --save-dev or --save-prod')
  if (command !== 'install' && (dev || exact || values.save || values['save-prod'])) throw new Error(usage)
  const config = projectSettings()
  const settings = {
    command, specs, dev, exact, prod: !!values['save-prod'], json: !!values.json,
    yes: values.yes, bin: values.bin, args: end < 0 ? [] : argv.slice(end + 1),
    manager: values.manager ?? 'auto', color: values.color ?? config.color,
    severity: values.severity ?? config.severity, reputation: values.reputation ?? config.reputation,
    cache: config.cache && !values['no-cache'], minAgeDays: config.minAgeDays
  }
  if (values['min-age-days'] !== undefined) {
    if (!/^\d+$/.test(values['min-age-days'])) throw new Error('Expected an integer for --min-age-days')
    settings.minAgeDays = Number(values['min-age-days'])
  }
  validate(settings)
  return settings
}
