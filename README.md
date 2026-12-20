# npm-supply-chain-scan

A zero-dependency TypeScript CLI that scans an npm project's `package.json` and `package-lock.json` for supply-chain risk signals: install scripts that run code at `npm install` time, typosquats of popular packages, missing source repositories, brand-new packages, single-maintainer packages, missing integrity hashes, and non-registry sources.

It is a heuristic signal scanner, not a vulnerability database. It does not replace `npm audit`; it answers a different question: "does anything in this dependency tree look like the shape of a supply-chain attack, and what is the evidence?"

## Quickstart

Requires Node.js ≥ 20. There are no runtime dependencies.

```bash
npm install
npm test        # 14 tests, all green
npm run demo    # scans the committed risky fixture and prints the report
```

Scan any npm project directory:

```bash
npm run build
node dist/src/cli.js /path/to/project            # human-readable report
node dist/src/cli.js /path/to/project --json     # machine-readable report
node dist/src/cli.js /path/to/project --online   # also fetch registry metadata
node dist/src/cli.js /path/to/project --fail-on medium
```

Exit codes: `0` when no finding is at or above the `--fail-on` severity (default `high`), `1` when findings trip the gate, `2` for usage or I/O errors (for example, no `package-lock.json` in the directory). That makes the scanner a one-line CI gate.

## Example report

`npm run demo` scans `fixtures/demo-project`, a three-package fixture whose lockfile contains the classic typosquat `lodahs` with an install script. Real output:

```text
npm-supply-chain-scan: 3 locked package(s) scanned
findings: 2 (high 1, medium 1, low 0, info 0)
[HIGH] typosquat lodahs@1.0.0 — edit distance 1 from popular package "lodash"
    lodahs looks like a typosquat of lodash; verify this is the package you meant to install.
[MEDIUM] install-script lodahs@1.0.0 — scripts: (lockfile hasInstallScript)
    lodahs runs code during install; review the script before trusting this dependency.
```

The same CLI pointed at this repository itself reports `findings: 0` over its 24 locked packages.

## Rules

| Rule | Severity | What it checks | Evidence quoted |
| --- | --- | --- | --- |
| `typosquat` | high | Damerau-Levenshtein distance ≤ 2 from a curated popular-package list, with false-positive guards (below) | the matched popular package and distance |
| `install-script` | medium | `preinstall` / `install` / `postinstall` present in the lockfile flag, the installed `node_modules` package.json, or registry metadata | the script names found |
| `missing-integrity` | medium | HTTPS-resolved tarball with no `integrity` hash in the lockfile | the resolved URL |
| `non-registry-source` | high (plain HTTP) / medium (git, file, …) | `resolved` outside the HTTPS registry | the resolved URL |
| `lockfile-drift` | medium | dependency declared in `package.json` but absent from the lockfile | both manifest names |
| `new-package` | medium | first published less than 30 days before the scan (needs metadata) | publish timestamp and age in days |
| `single-maintainer` | low | exactly one maintainer (needs metadata) | maintainer count |
| `missing-repository` | low | no `repository` field where a metadata source would declare one | the missing field |

Every finding carries an `evidence` string quoting the concrete input that triggered it, so a human can re-check the signal instead of trusting the tool.

## Typosquat guards

Naive edit-distance matching false-positives constantly, so the matcher refuses to flag when:

- the name exactly matches a popular package;
- the name is shorter than 4 characters (distance is meaningless there);
- the name is a popular package plus a `-` suffix (`lodash-es`, `react-dom` are legitimate variant patterns);
- the name is scoped and the scope does not match a scoped popular target (`@types/node` is never compared with unscoped names, while `@types/nod` still flags against `@types/node`);
- candidate and target differ in their first character (`fine` is distance 2 from `vite`, and is not a typosquat of it).

## Library use

The scan core is pure: no filesystem or network access, with an injectable clock and metadata fixtures, so it can run in tests or other tooling.

```ts
import { scanProject, exitCodeFor } from "@toniadreal/npm-supply-chain-scan";

const report = scanProject({
  packageJson,          // parsed package.json
  lockfile,             // parsed package-lock.json (v1, v2, or v3)
  metadata: {           // optional offline registry fixtures
    fresh: { publishedAt: "2026-12-15T00:00:00Z", maintainers: ["solo"], repository: null },
  },
  options: { now: new Date("2026-12-20T00:00:00Z") },
});
process.exit(exitCodeFor(report, "high"));
```

## Offline by default, online on request

The default scan reads only local files: the two manifests plus `node_modules/*/package.json` when present. Registry metadata signals (`new-package`, `single-maintainer`, registry-side `missing-repository`) need metadata, which can come from offline fixtures through the library API or from `--online`, which fetches `registry.npmjs.org` per package. Tests exercise the online path with an injected fetch; the test suite itself never touches the network.

## Honest boundaries

- Heuristics are not a vulnerability database. A clean report means "no risk signals found", not "this tree is safe". Run `npm audit` for known-vulnerability matching.
- The popular-package list is small and hand-curated (~100 names plus 16 scoped). Typosquats of packages outside the list are not detected.
- Install scripts are flagged, not judged: legitimate packages (native builds, binary downloads) use them too. The finding is a prompt to read the script.
- The scanner reads manifests; it does not execute install scripts, inspect tarball contents, or verify that a declared repository actually contains the published code.
- Malformed manifests fail closed with a named `TypeError` instead of silently scanning nothing.

## Development

```bash
npm install
npm test          # builds, then runs node:test suites (14 tests)
npx tsc --noEmit  # strict typecheck
npm run demo      # fixture report + CI exit code
```

The typosquat threshold is pinned by a mutation check: widening the edit-distance limit from 2 to 4 in a scratch copy turns the false-positive guard tests red, which is how the guards earn their keep.

## License

MIT. See [LICENSE](LICENSE). Security notes: [SECURITY.md](SECURITY.md).
