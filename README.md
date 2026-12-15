# npxs

**Beta** · Scan public npm packages and their dependencies before installing or running them. By default, `npxs` blocks critical advisories, known malware, suspected typos and suspicious install hooks. Existing dependencies can also block a new install.

## Install from GitHub

Use Node.js 22+, npm 11.16+ and a Unix-like shell. This setup uses the GitHub checkout and public npm dependencies. You don’t need an npm account or a published copy of `npxs`.

```sh
git clone https://github.com/akshaykg42/npxs.git
cd npxs
npm ci --ignore-scripts
npm link --ignore-scripts
npxs --version
```

Keep the checkout while linked. To skip the global link, run `node /path/to/npxs/npxs.mjs scan` from your project. Only commands run through `npxs` get these checks.

## Try it in a temporary project

```sh
cd "$(mktemp -d)"
printf '%s\n' '{"name":"npxs-demo","private":true}' > package.json
npxs install is-number@7.0.0
npxs scan
```

A passing scan ends with `Scan passed. Project files unchanged.` Try these commands in the same directory to see three reasons an install can stop. The output is abbreviated and advisory ranges can change.

```text
$ npxs install lodash@4.17.11
BLOCK [npm] lodash@… (direct) critical …

$ npxs install mkdirp@0.5.1
BLOCK [npm] minimist@… (transitive) critical …

$ npxs install lodahs
BLOCK [name] lodahs (direct) typo Name resembles "lodash". Verify the package spelling.
```

The second example catches a dependency pulled in by `mkdirp`. A blocked install leaves `package.json`, the lockfile and `node_modules` untouched.

## Everyday commands

Run these in the directory containing your project’s `package.json`.

```sh
npxs scan --severity high                  # block high and critical advisories
npxs scan --json --no-cache                # fresh archive checks, JSON on stdout
npxs scan --manager pnpm                   # choose a lockfile explicitly
npxs install                               # check and install the project
npxs install express                       # add a runtime dependency
npxs install -D -E prettier@3.5.3           # save an exact development dependency
npxs install --reputation block --min-age-days 14
```

Use `-D` (`--save-dev`) and `-E` (`--save-exact`) to control how packages are saved. npm also accepts `-P` (`--save-prod`) for production dependencies. Run `npxs --help` for available flags.

| Manager | Read-only scan | Install with lifecycle scripts disabled |
| --- | --- | --- |
| npm | `package-lock.json` v2/v3, or a temporary resolution if missing | npm 11.16+ |
| pnpm | `pnpm-lock.yaml` v9 | pnpm 10+ |
| Bun | Text `bun.lock` v0/v1 | Bun 1.2+ |
| Yarn | Classic v1 or modern Yarn `yarn.lock` | Scan only |

`--manager auto` uses the lockfile, then the manifest’s `packageManager` field, then npm. If several lockfiles exist, choose one explicitly. Only npm can scan without a lockfile. A temporary resolution may differ on a later run. npm checks locked declarations and runs `npm ci --dry-run` on a temporary copy. Scans inspect published archives, so they won’t detect local changes in `node_modules`.

Use a single project with public packages from `registry.npmjs.org`. Workspace roots, project `.npmrc`, shrinkwrap, private packages, Git and local sources are unsupported. Convert binary `bun.lockb` to text first. pnpm and Bun installs also reject overrides, patches and certain project or ancestor configuration files. Modern Yarn scans verify npm tarballs using registry metadata because Yarn checksums describe ZIPs.

### Installation and rollback

After checks pass, `npxs install` backs up the manifest, lockfile and existing `node_modules` in `.npxs-transaction/`. It runs `npm ci` or a frozen pnpm/Bun install. Packages requiring build scripts may need separate review.

A failed installation triggers restoration of the original files. Avoid concurrent edits and allow space for both dependency trees. If interrupted or recovery fails, inspect `.npxs-transaction/` before retrying. Its `original-*` entries may hold the only copies of your files.

### Run a trusted CLI

```sh
npxs exec prettier@3.5.3 -- --version
```

`exec` scans one npm package and its dependencies, asks for confirmation, installs in a temporary directory and runs a Node.js executable in **your current directory**. Select a specific executable with `--bin NAME` and pass arguments after `--`. Use `--yes` only when you already trust the program. Noninteractive runs require it.

**The program runs with your permissions.** A reduced environment and temporary home still allow file and network access. Use an isolated machine for untrusted code. `exec` uses npm, supports human-readable output only and returns the program’s exit code once it runs.

## Policy and output

Set project defaults in `.npxsrc`, a JSON file in the current directory. Command-line flags override these settings.

```json
{
  "severity": "high",
  "reputation": "warn",
  "minAgeDays": 7,
  "cache": true,
  "color": "auto"
}
```

- **Severity** sets the minimum blocking advisory level. Choose `info`, `low`, `moderate`, `high` or `critical` (default). Lower levels warn. Unscored OSV advisories, malware, suspected typos and suspicious hooks always block.
- **Reputation** defaults to `warn`. Choose `block` to reject flagged releases or `off` to skip registry history. Signals include releases younger than seven days by default, previously unseen publishers, complete maintainer turnover, new install hooks and dependency growth of at least five packages and 50%. `--min-age-days 0` disables the age rule. Missing history stays informational even in block mode.
- **Output** supports `--color auto|always|never`. For `scan` and `install`, `--json` prints one object with `status`, `exitCode`, `command` and `findings`. Each blocking finding includes a suggested `nextStep`.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | `passed` | Scan or installation completed |
| 1 | `blocked` | A policy check stopped the command |
| 2 | `error` | Invalid input, incomplete required check or operational failure |

## What gets checked

Checks stop at the first blocking stage. The scanner compares package names against a [local list](lib/typos.mjs), queries npm audit or npm’s bulk advisory API, verifies archive integrity and identity, inspects install hooks, checks exact versions with [OSV](https://osv.dev/) and reviews registry history.

`npxs` reads `preinstall`, `install` and `postinstall` without executing them. It follows simple script aliases and local imports. Suspicious combinations include downloading and executing code or accessing credentials alongside network activity. Heuristics can miss threats and flag legitimate releases. See the [security policy](SECURITY.md).

- **npm and OSV receive dependency names and versions.** Both services must be reachable for a full scan. For HTTP proxies, try `NODE_USE_ENV_PROXY=1` on supported Node versions.
- **The archive cache lasts up to seven days.** Changes to integrity hashes, package identities or inspection rules invalidate prior checks. `--no-cache` bypasses reads and writes. Advisory checks stay live. Use a trusted cache directory at `$XDG_CACHE_HOME/npxs` or `~/.cache/npxs`. Package managers maintain separate caches.
- **Archive limits** are 50,000 files, 64 MiB compressed and 256 MiB expanded. Manifests and inspected source files are limited to 1 MiB each. Each hook can reach 64 sources and 8 MiB of local files.

## GitHub Actions

Save this as `.github/workflows/npxs.yml`. The pinned Action requires a committed npm `package-lock.json`. Set `working-directory` relative to the checkout. This example blocks high and critical advisories. Omit `severity` for the critical default.

```yaml
name: Check npm dependencies
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: akshaykg42/npxs@3d7ae46d9106512fdc3133df2d423bf9a100aa9c
        with:
          severity: high
          working-directory: .
```

The Action sets up Node 24 on Linux and installs the scanner’s dependencies in a temporary directory. It runs `scan --no-cache` and fails the job on a blocking finding or incomplete check. No secrets are required. Make the check required in branch rules to enforce it before merging.

## Maintainers

Run `npm test` locally or dispatch the [npm CLI release workflow](.github/workflows/npm-release.yml) manually to test and preview the package without publishing.

Before publishing, verify ownership of the npm package and configure its GitHub Actions trusted publisher for `akshaykg42/npxs`, workflow `npm-release.yml`, with no environment. Public npm provenance requires a public repository with matching package metadata. The workflow uses OIDC and needs no npm token.

Publish a GitHub Release whose tag matches the version in `package.json`. A tag like `v0.1.0-beta.1` publishes to npm’s `beta` tag. A stable `vX.Y.Z` publishes to `latest`. Drafts, tag pushes alone and `action-v…` releases skip npm publishing.

## License

[MIT](LICENSE)
