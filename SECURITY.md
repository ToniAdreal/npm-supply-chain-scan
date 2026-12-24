# Security notes

`npm-supply-chain-scan` is a read-only heuristic scanner. It parses `package.json`, `package-lock.json`, and `node_modules/*/package.json` as JSON data. It never executes install scripts, never evaluates package code, and never writes to the scanned directory.

- **Offline by default.** Network access happens only with `--online`, which fetches public registry metadata from `registry.npmjs.org` for each locked package name. Package names from the lockfile are URL-encoded before use.
- **Fail-closed parsing.** Malformed manifests throw a named `TypeError` and the CLI exits `2`; a broken lockfile is never reported as a clean scan. Malformed license-policy files fail the same way, so a typo'd policy never scans ungated.
- **Provenance is a signal check.** Attestation presence and source-repository consistency are compared from declared metadata; the attestation bundle is not fetched or cryptographically verified.
- **Heuristics, not verdicts.** Findings are risk signals with quoted evidence, not proof of maliciousness. A clean report is not a safety guarantee; pair this tool with `npm audit` and code review of flagged install scripts.
- **No credentials.** The tool reads no tokens or environment secrets and sends no request bodies.

Report issues via GitHub issues on this repository.
