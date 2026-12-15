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
npxs install                           # check and install the project
npxs install express                   # add a package
npxs install --severity high express   # block high and critical advisories
npxs install lodahs                    # stop and suggest checking the spelling of lodash
```

You can also run `node /path/to/npxs/npxs.mjs install` without linking. Only commands run through `npxs` get these checks.

## Policy

`--severity` sets the minimum advisory level for this run. Options from least to most severe are `info`, `low`, `moderate`, `high` and `critical` (default). Lower levels print warnings. Unscored OSV advisories, known malware, suspected typos and suspicious install hooks block at every setting.

| Exit | Meaning | Project impact |
| --- | --- | --- |
| 0 | All checks passed and npm finished | Updated lockfile and fresh `node_modules` |
| 1 | A security check blocked installation | No project files changed |
| 2 | Invalid input, incomplete check or installation failure | Check failures leave the project untouched. A failed `npm ci` can leave changes. |

## What runs

Checks stop at the first blocking stage. An existing dependency can block adding an unrelated package.

1. **Names and versions.** Check requested names, then resolve a temporary copy of the project using `npm install --package-lock-only --ignore-scripts`. Check resolved names too, including nested, aliased and bundled packages. A [local list](lib/typos.mjs) of popular names catches nearby spellings, swapped letters and some lookalike characters.
2. **npm audit.** Check the proposed tree, including development, peer and optional dependencies. Reject npm offline mode and incomplete or inconsistent reports.
3. **Install scripts.** Download public package archives, verify their lockfile integrity and confirm the package name and version. Read files in memory without extracting or executing them. Inspect `preinstall`, `install` and `postinstall`, following simple npm script aliases, local files and imports. Flag combinations such as downloading and executing code, decoding and evaluating data, or accessing credentials alongside network activity.
4. **[OSV](https://osv.dev/).** Query exact npm package versions in batches and check active advisories. OpenSSF `MAL-` records and aliases block, as do explicit malware titles from npm or OSV. Use the highest applicable severity label, numeric score or CVSS 3.x base score. An unsupported vector alone counts as unscored.
5. **Installation.** Recheck the project files for concurrent edits. Write the approved files and run `npm ci --ignore-scripts` in the selected directory. This replaces `node_modules`. Packages that depend on build scripts may need separate review.

## Boundaries

- Use a trusted project, npm configuration and registry. This tool supports public packages on `registry.npmjs.org`, single-project installs and npm lockfiles v2/v3. Workspace roots, project `.npmrc` files, shrinkwrap, Git or local sources, private packages and extra npm install flags are unsupported.
- npm receives dependency information and may populate its cache. OSV receives package names and versions after the public archives have been verified. Both services must be reachable for a full scan. If your network uses an HTTP proxy, enable Node's environment proxy support where available with `NODE_USE_ENV_PROXY=1`.
- Archive inspection adds network and memory costs. Limits per archive are 64 MiB compressed, 256 MiB expanded and 50,000 files. Manifests and reached source files have a 1 MiB limit each. Each hook can reach 64 sources and 8 MiB of local files. Exceeding a limit stops the scan.
- Advisories can lag behind new threats. Name and script checks are heuristics and can flag legitimate packages or miss unfamiliar names, dynamic paths or hidden behavior. Application code can still execute when imported. Avoid concurrent project edits during installation.

## Tests

Run `npm test`. The suite uses offline npm and OSV fixtures, in-memory archives and a real npm install of an empty project under a workspace root.
