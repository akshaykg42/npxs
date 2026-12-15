# Security policy

The current beta on the main branch is the supported version. Upgrade to the latest revision before reporting a problem.

## Report privately

Use [GitHub’s private vulnerability reporting form](https://github.com/akshaykg42/npxs/security/advisories/new) if available. Otherwise contact the maintainer privately through the contact details on [their profile](https://github.com/akshaykg42). If no private channel is available, open an issue requesting one without including sensitive details.

Include the commit or version, Node.js and package manager versions, expected and observed behavior, and a minimal, inert reproduction. Remove credentials, tokens, personal details and private package names. Never attach live malware.

## Trust boundaries

Use a trusted project, package manager installation, configuration, registry and local cache. The scanner sends dependency names and versions to npm and OSV. Use public packages only. Use `--no-cache` for a fresh archive check. Review findings and verify publishers before executing code.

Scans use published advisories and static heuristics. They can miss threats and flag legitimate packages. Installation scripts stay disabled. The optional exec command runs code with your user permissions in the current directory after approval. Its reduced environment and temporary install still allow filesystem and network access. Use an isolated machine for untrusted software.
