# npxs

Check an npm project's proposed dependency tree for known critical vulnerabilities before installing it.

## Use

Requires Node.js 22+, npm 11.16+ and a Unix-like shell. Run `npm link` in this checkout to put `npxs` on your PATH, or run the script directly with Node. No runtime dependencies.

From a project directory containing package.json, run one of the following.

```sh
npxs install                     # install the project's dependencies
npxs install is-number@7.0.0     # add a package
npxs install mkdirp@0.5.1        # example blocked by a critical minimist advisory
```

## What happens

1. npm resolves registry dependencies using temporary copies of the manifest and existing lockfile. Resolution may use the network and npm cache.
2. npm audit checks the proposed lockfile, including development, optional and peer dependencies. The configured registry receives dependency information.
3. A critical finding exits with code 1. A failed or incomplete audit exits with code 2. Both stop before updating the project.
4. On approval, npxs writes the proposed files and runs npm ci with lifecycle scripts disabled. Success exits with code 0. Like any npm ci, this replaces node_modules. Installation failures exit with code 2 and may leave updated files or a partial install.

Only use trusted projects and npm configuration. Audit coverage depends on the registry and published advisories. Lower severities are allowed. This cannot detect every malicious package. Packages requiring build scripts may need separate review. Workspaces, project .npmrc, shrinkwrap, non-registry sources and extra npm flags are unsupported.

Run `npm test` for offline CLI tests using a simulated npm executable.
