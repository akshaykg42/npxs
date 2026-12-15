import { chmodSync, lstatSync, mkdirSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'

const transactionDir = '.npxs-transaction'
const stat = path => lstatSync(path, { throwIfNoEntry: false })

// All moves stay on the project filesystem. An existing transaction directory
// may hold the sole copy of a previous tree, so never reuse or remove it.
export function transactionalInstall({ cwd, manifest, lockName = 'package-lock.json', lock, install }) {
  if (!lockName || basename(lockName) !== lockName ||
      ['.', '..', 'package.json', 'node_modules', transactionDir].includes(lockName)) {
    throw new Error('Invalid project lockfile name')
  }
  const root = realpathSync(cwd)
  const backup = join(root, transactionDir)
  const files = [['package.json', manifest], [lockName, lock], ['node_modules']]
  const moved = []
  let result
  try {
    mkdirSync(backup, { mode: 0o700 })
  } catch (error) {
    if (error.code !== 'EEXIST') throw error
    throw new Error('Another install or an unfinished transaction exists at ' + backup)
  }

  try {
    // Prepare and validate both files before disturbing any original.
    for (const [name, text] of files) {
      const original = stat(join(root, name))
      if (name === 'node_modules') {
        if (original && !original.isDirectory() && !original.isSymbolicLink()) {
          throw new Error('Expected a directory or symlink at node_modules')
        }
        continue
      }
      if (original && !original.isFile()) throw new Error('Expected a regular file at ' + name)
      const proposed = join(backup, 'new-' + name)
      writeFileSync(proposed, text, { flag: 'wx' })
      if (original) chmodSync(proposed, original.mode & 0o777)
    }
    for (const [name] of files) {
      const path = join(root, name)
      const saved = stat(path) ? join(backup, 'original-' + name) : null
      if (saved) renameSync(path, saved)
      moved.push({ name, path, saved })
    }
    for (const name of ['package.json', lockName]) {
      renameSync(join(backup, 'new-' + name), join(root, name))
    }
    result = install()
  } catch (error) {
    const failures = []
    // Move incomplete output aside first, including symlinks and directories.
    // A problem restoring one path must not prevent recovery of the others.
    for (const { name, path, saved } of moved.reverse()) {
      try {
        if (stat(path)) renameSync(path, join(backup, 'partial-' + name))
        if (saved) renameSync(saved, path)
      } catch (failure) {
        failures.push(failure)
      }
    }
    if (!failures.length) {
      try {
        rmSync(backup, { recursive: true })
      } catch (failure) {
        failures.push(failure)
      }
    }
    if (failures.length) {
      throw new AggregateError([error, ...failures],
        error.message + '. Recovery incomplete. Inspect ' + backup + ' before retrying. ' + failures[0].message)
    }
    throw error
  }

  // Cleanup can partially delete old files. Never roll back after it starts.
  try {
    rmSync(backup, { recursive: true })
  } catch (error) {
    throw new Error('Installation succeeded but cleanup failed at ' + backup + '. ' + error.message)
  }
  return result
}
