import { spawnSync } from 'node:child_process'
import { closeSync, mkdtempSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

function packageFile(root, path) {
  if (typeof path !== 'string' || !path || path.startsWith('/') || /[\\\x00-\x1f]/.test(path) ||
      path.split('/').some(part => part === '..' || part === 'node_modules')) {
    throw new Error('Expected a file inside the selected package')
  }
  const file = join(root, path)
  // The stage root is canonical. Reject symlinks in the package directory,
  // the manifest and the entrypoint, including intermediate directories.
  if (realpathSync(file) !== file || !statSync(file).isFile()) {
    throw new Error('Expected a regular package file without links')
  }
  return file
}

function selectBin(manifest, requested) {
  const preferred = basename(manifest.name)
  const bins = typeof manifest.bin === 'string' ? { [preferred]: manifest.bin } : manifest.bin
  if (!bins || typeof bins !== 'object' || Array.isArray(bins) || !Object.keys(bins).length) {
    throw new Error('Package has no executable bin')
  }
  const names = Object.keys(bins)
  const selected = requested ?? (names.length === 1 ? names[0] : preferred)
  if (!Object.hasOwn(bins, selected)) {
    if (requested !== undefined) throw new Error('Unknown package bin')
    throw new Error('Multiple package bins. Select one with --bin')
  }
  return bins[selected]
}

function checkNodeBin(file) {
  const fd = openSync(file, 'r')
  const header = Buffer.alloc(512)
  let line
  try {
    const length = readSync(fd, header)
    line = header.toString('utf8', 0, length).split('\n', 1)[0].trimEnd()
  } finally {
    closeSync(fd)
  }
  const supported = line.startsWith('#!')
    ? /^#!\s*(?:\/usr\/bin\/env\s+node|\/(?:usr\/(?:local\/)?)?bin\/node)$/.test(line)
    : /\.[cm]?js$/.test(file)
  if (!supported) throw new Error('Only Node.js bins without interpreter flags are supported')
}

// Limit ambient credentials and configuration. This does not restrict what
// executed code can access on the filesystem or network under the caller's UID.
function childEnvironment(stage) {
  const home = mkdtempSync(join(stage, 'home-'))
  const env = { HOME: home, TMPDIR: home, PATH: dirname(process.execPath) + ':/usr/bin:/bin' }
  for (const key of ['LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'NO_COLOR', 'FORCE_COLOR']) {
    if (process.env[key] !== undefined) env[key] = process.env[key]
  }
  return env
}

export function executeBin({ stage, name, bin, args = [] }) {
  if (typeof name !== 'string' || !/^(?:@[\w.-]+\/)?[a-z0-9][\w.-]*$/i.test(name)) {
    throw new Error('Invalid package name')
  }
  const root = join(realpathSync(stage), 'node_modules', name)
  const json = readFileSync(packageFile(root, 'package.json'), 'utf8')
  const manifest = JSON.parse(json.replace(/^\uFEFF/, ''))
  if (manifest.name !== name) throw new Error('Installed package name mismatch')
  const file = packageFile(root, selectBin(manifest, bin))
  checkNodeBin(file)
  const result = spawnSync(process.execPath, ['--', file, ...args], {
    cwd: process.cwd(), shell: false, stdio: 'inherit', env: childEnvironment(stage)
  })
  if (result.error) throw result.error
  if (result.signal) throw new Error('Package terminated by ' + result.signal)
  return result.status
}
