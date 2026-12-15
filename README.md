# npxs

Check public npm packages and their dependencies before installing them. By default, `npxs` blocks critical vulnerabilities, known malware, suspected misspellings of popular packages and suspicious install scripts.

## Quick start

Use Node.js 22+, npm 11.16+ and a Unix-like shell. In this checkout, install the pinned archive reader and link the CLI.

```sh
npm ci --ignore-scripts
npm link --ignore-scripts
```

In a project containing `package.json`, choose a command.

```sh
npxs scan                              # check the project without installing
npxs scan --severity high              # fail on high or critical advisories
npxs scan --no-cache                   # download and inspect every archive again
npxs install                           # check and install the project
npxs install express                   # add a package
npxs install --severity high express   # block high and critical advisories
npxs install lodahs                    # stop and suggest checking the spelling of lodash
```

You can also run `node /path/to/npxs/npxs.mjs install` without linking. Only commands run through `npxs` get these checks.

## Read-only scans

Run `npxs scan` in a project with `package.json`. With an existing lockfile, the scanner compares dependency declarations and runs `npm ci --dry-run` on a temporary copy. It checks the exact locked versions. A stale lockfile stops the scan with exit code 2. Without a lockfile, it resolves a temporary tree, which can change on a later run. Neither path installs dependencies or edits the project's files. The scanner checks registry packages, so local edits inside `node_modules` are outside its scope.

## Scan cache

Both commands can reuse successful archive inspections for up to seven days. The key covers the package identities, registry URLs, integrity hashes, bundled paths, inspection rules and scanner package metadata. A new lockfile version of a dependency or a change to the inspection rules forces another check. npm audit, OSV and name checks stay live on every run that reaches them.

The cache stores up to 10,000 hashed keys and timestamps in `$XDG_CACHE_HOME/npxs/archives-v1.json` or `~/.cache/npxs/archives-v1.json`. Use a trusted, private cache directory. If it is unavailable or unreadable, scanning continues without reuse. Pass `--no-cache` to skip both reads and writes. npm maintains its own separate cache.

## Policy

`--severity` sets the minimum advisory level for this run. Options from least to most severe are `info`, `low`, `moderate`, `high` and `critical` (default). Lower levels print warnings. Unscored OSV advisories, known malware, suspected typos and suspicious install hooks block at every setting.

| Exit | Meaning | Project impact |
| --- | --- | --- |
| 0 | Checks passed | Scan leaves the project unchanged. Install updates the lockfile and replaces `node_modules` |
| 1 | A security check blocked installation | No project files changed |
| 2 | Invalid input, incomplete check or installation failure | Check failures leave the project untouched. A failed `npm ci` can leave changes. |

## What runs

Checks stop at the first blocking stage. An existing dependency can block adding an unrelated package.

1. **Names and versions.** Check requested names, then validate the existing lockfile for scans or resolve a temporary copy using `npm install --package-lock-only --ignore-scripts`. Check resolved names too, including nested, aliased and bundled packages. A [local list](lib/typos.mjs) of popular names catches nearby spellings, swapped letters and some lookalike characters.
2. **npm audit.** Check the proposed tree, including development, peer and optional dependencies. Reject npm offline mode and incomplete or inconsistent reports.
3. **Install scripts.** For each uncached archive, download the public package, verify its lockfile integrity and confirm the package name and version. Read files in memory without extracting or executing them. Inspect `preinstall`, `install` and `postinstall`, following simple npm script aliases, local files and imports. Flag combinations such as downloading and executing code, decoding and evaluating data, or accessing credentials alongside network activity.
4. **[OSV](https://osv.dev/).** Query exact npm package versions in batches and check active advisories. OpenSSF `MAL-` records and aliases block, as do explicit malware titles from npm or OSV. Use the highest applicable severity label, numeric score or CVSS 3.x base score. An unsupported vector alone counts as unscored.
5. **Completion.** Recheck the project files for concurrent edits. A scan ends here. For an install, write the approved files and run `npm ci --ignore-scripts` in the selected directory. This replaces `node_modules`. Packages that depend on build scripts may need separate review.

## GitHub Actions

Save the following as `.github/workflows/npxs.yml` in a repository with a committed lockfile. The example fails on high or critical advisories. Omit `severity` for the default critical threshold. Set `working-directory` to the project folder relative to the checkout when needed.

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
      - uses: akshaykg42/npxs@1cbd0de938981de566f623b5d978b8c20340420e
        with:
          severity: high
          working-directory: .
```

The action sets up Node 24 on a Linux runner and installs the scanner's own dependencies in a temporary directory. It runs `scan --no-cache` against the checked-out project and fails the job on either a blocking finding or an incomplete check. It requires no secrets. To enforce the result before merging, make this check required in the repository's branch rules.

## Boundaries

- Use a trusted project, npm configuration and registry. This tool supports public packages on `registry.npmjs.org`, single-project installs and npm lockfiles v2/v3. Workspace roots, project `.npmrc` files, shrinkwrap, Git or local sources, private packages and extra npm install flags are unsupported.
- npm receives dependency information and may populate its cache. OSV receives package names and versions after the public archives have been verified. Both services must be reachable for a full scan. If your network uses an HTTP proxy, enable Node's environment proxy support where available with `NODE_USE_ENV_PROXY=1`.
- Archive inspection adds network and memory costs. Limits per archive are 64 MiB compressed, 256 MiB expanded and 50,000 files. Manifests and reached source files have a 1 MiB limit each. Each hook can reach 64 sources and 8 MiB of local files. Exceeding a limit stops the scan.
- Advisories can lag behind new threats. Name and script checks are heuristics and can flag legitimate packages or miss unfamiliar names, dynamic paths or hidden behavior. Application code can still execute when imported. Avoid concurrent project edits during installation.

## Tests

Run `npm test`. The suite uses offline npm and OSV fixtures, in-memory archives and a real npm install of an empty project under a workspace root.
