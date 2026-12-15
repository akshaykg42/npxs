import { posix } from 'node:path'

const hooks = ['preinstall', 'install', 'postinstall']
const decoder = new TextDecoder()
const literalLog = /^[ \t]*console\.(?:log|info|warn|error)\([ \t]*(?:"[^"\\\n]*"|'[^'\\\n]*')[ \t]*\);?[ \t]*$/gm

// Collect only text reachable through simple script aliases and local paths.
// Count only reachable sources, regardless of file order in the archive.
function hookSources(hook, scripts, files, prefix = '') {
  const sources = new Map()
  let references = 0
  let remaining = 8 * 1024 * 1024

  function add(key, text, directory = '.') {
    if (sources.has(key)) return
    if (typeof text !== 'string' || sources.size >= 64) {
      throw new Error('Cannot fully inspect ' + hook + ' within script scan limits')
    }
    sources.set(key, { text, directory })
  }

  function alias(name) {
    if (Object.hasOwn(scripts, name)) add('script:' + name, scripts[name])
  }

  function local(path, directory) {
    const base = posix.join(directory, path)
    for (const suffix of ['', '.js', '.cjs', '.mjs', '/index.js']) {
      const file = prefix + base + suffix
      if (files.has(file)) {
        if (sources.has('file:' + file)) return
        const bytes = files.get(file)
        if (bytes.length > 1024 * 1024 || bytes.length > remaining) {
          throw new Error('Cannot fully inspect ' + hook + ' within script scan limits')
        }
        remaining -= bytes.length
        const text = decoder.decode(bytes).replace(literalLog, '')
        add('file:' + file, text, posix.dirname(base + suffix))
        return
      }
    }
  }

  alias(hook)
  // Map iteration visits newly discovered sources and deduplicates cycles.
  for (const { text, directory } of sources.values()) {
    const commands = /(?:^|[;&|\n])[ \t]*(?:\w+=[^\s;&|]*[ \t]+)*(npm\s+run(?:-script)?|node|bash|sh|pwsh|powershell|\.\/)([^;&|\n]*)/g
    for (const [, command, args] of text.matchAll(commands)) {
      if (++references > 4096) throw new Error('Too many references in ' + hook)
      if (command !== './' && !/^\s/.test(args)) continue
      const target = /^\s*(?:-[\w=-]+\s+)*["']?([\w:./-]+)/.exec(args)?.[1]
      if (!target) continue
      if (command.startsWith('npm')) {
        for (const prefix of ['pre', '', 'post']) alias(prefix + target)
      } else {
        local(target, '.')
      }
    }
    const imports = /\b(?:(?:require|import)\s*\(|import|from)\s*['"](\.{1,2}\/[^'"\r\n]+)['"]/g
    for (const [, path] of text.matchAll(imports)) {
      if (++references > 4096) throw new Error('Too many references in ' + hook)
      local(path, directory)
    }
  }
  return Array.from(sources.values(), source => source.text).join('\n')
}

// Combinations matter. Compilers, downloads and environment reads on their
// own are all common during legitimate package installations.
function reasons(text) {
  const matches = []
  const network = /\b(?:curl|wget|invoke-webrequest|invoke-restmethod|fetch\s*\(|https?\.(?:get|request)\s*\(|axios\b)/i
  const secrets = /(?:\.npmrc\b|\.ssh\/|\.aws\/credentials\b|\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b|JSON\.stringify\s*\(\s*process\.env\s*[,)]|\bprintenv\b)/i
  const dynamic = /\b(?:eval|vm\.runIn\w+Context)\s*\(/i

  if (/\b(?:curl|wget|invoke-webrequest|invoke-restmethod)\b[^|;&\n]{0,2048}\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:sh|bash|zsh|node|python3?|iex|invoke-expression)\b/i.test(text) ||
      /\b(?:bash|sh|eval)\s+[^;\n]{0,128}\$\(\s*(?:curl|wget)\b/i.test(text) ||
      (network.test(text) && dynamic.test(text))) {
    matches.push('download combined with dynamic execution')
  }
  if (/\b(?:powershell|pwsh)\b[^\n;]{0,128}\s-enc(?:odedcommand)?\b/i.test(text) ||
      /\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|node)\b/i.test(text) ||
      (/\b(?:atob\s*\(|Buffer\.from\s*\([^;\n]{0,1024}['"]base64['"])/i.test(text) &&
       (dynamic.test(text) || /\bnew\s+Function\s*\(/.test(text)))) {
    matches.push('encoded data combined with dynamic execution')
  }
  if (secrets.test(text) && network.test(text)) {
    matches.push('sensitive credentials or environment access combined with network activity')
  }
  return matches
}

export function scanScripts(pkg, manifest, files = new Map()) {
  const { name, version, direct } = pkg
  const scripts = manifest.scripts ?? {}
  const findings = []
  for (const hook of hooks) {
    const matches = reasons(hookSources(hook, scripts, files, pkg.prefix))
    if (matches.length) {
      findings.push({
        name, version, direct, source: 'scripts', kind: 'script', severity: 'high',
        message: hook + ' contains ' + matches.join(', ')
      })
    }
  }
  return findings
}
