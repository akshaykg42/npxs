// A small, reviewable reference set. An exact match only suppresses the name
// heuristic. Other checks still apply to every package, including these names.
const references = new Set(`
  axios bcrypt bcryptjs body-parser chalk commander cors cross-env debug dotenv
  esbuild eslint express fastify helmet jest jquery jslint jsonwebtoken lodash lodash-es
  moment mongodb mongoose mssql multer mysql mysql2 next node-fetch nodemailer nodemon
  npm passport playwright pnpm postcss preact prettier prisma puppeteer react
  react-dom react-native react-redux react-router react-router-dom redis redux
  rollup sass scrypt sharp socket.io socket.io-client tailwindcss tslint typescript uuid vite
  vitest vue webpack yarn zod
  @angular/cli @angular/common @angular/core @aws-sdk/client-s3
  @babel/core @babel/parser @babel/preset-env @babel/preset-react @eslint/js
  @nestjs/common @nestjs/core @playwright/test @prisma/client @reduxjs/toolkit
  @swc/core @tanstack/react-query @testing-library/jest-dom @testing-library/react
  @types/express @types/jest @types/lodash @types/node @types/react @types/react-dom
  @typescript-eslint/eslint-plugin @typescript-eslint/parser
  @vitejs/plugin-react @vitejs/plugin-vue @vue/cli
`.trim().split(/\s+/))

function parts(name) {
  const slash = name.indexOf('/')
  return slash < 0 ? ['', name] : [name.slice(1, slash), name.slice(slash + 1)]
}

function fold(text) {
  return text.replace(/[._-]/g, '').replaceAll('0', 'o').replace(/[1l]/g, 'i')
}

function resembles(candidate, target) {
  if (!candidate || !target) return false
  if (fold(candidate) === fold(target)) return true
  if (Math.abs(candidate.length - target.length) > 1) return false

  // Skip the common prefix. A single adjacent swap is distinctive even in
  // short names. Arbitrary edits would yield noisy pairs like "text"/"next".
  let i = 0
  while (i < candidate.length && candidate[i] === target[i]) i++
  if (candidate.length === target.length) {
    if (candidate[i] === target[i + 1] && candidate[i + 1] === target[i] &&
        candidate.slice(i + 2) === target.slice(i + 2)) return true
    return target.length >= 5 && candidate.slice(i + 1) === target.slice(i + 1)
  }

  const [short, long] = candidate.length < target.length ? [candidate, target] : [target, candidate]
  const doubled = i > 0 && long[i] === long[i - 1]
  return (target.length >= 5 || doubled) && short.slice(i) === long.slice(i + 1)
}

const targets = [...references].map(name => [name, ...parts(name)])

export function scanTypos(packages) {
  const findings = []
  for (const { name, version, direct } of packages) {
    const lower = name.toLowerCase()
    if (references.has(lower)) continue
    const [scope, leaf] = parts(lower)
    // Keep scope boundaries intact. A matching leaf under another namespace
    // (e.g. @types/react) isn't evidence of impersonation by itself.
    const match = targets.find(([, targetScope, targetLeaf]) =>
      scope === targetScope
        ? resembles(leaf, targetLeaf)
        : leaf === targetLeaf && resembles(scope, targetScope))
    if (match) {
      findings.push({
        name, version, direct, source: 'name', kind: 'typo', severity: 'high',
        message: `Name resembles "${match[0]}". Verify the package spelling.`
      })
    }
  }
  return findings
}
