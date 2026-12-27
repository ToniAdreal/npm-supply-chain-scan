# npm-supply-chain-scan

A zero-dependency TypeScript CLI that scans an npm project's `package.json` and `package-lock.json` for supply-chain risk signals: install scripts that run code at `npm install` time, typosquats of popular packages, missing source repositories, brand-new packages, single-maintainer packages, missing integrity hashes, and non-registry sources. Optional gates add provenance-attestation signals and SPDX license-policy checks.

It is a heuristic signal scanner, not a vulnerability database. It does not replace `npm audit`; it answers a different question: "does anything in this dependency tree look like the shape of a supply-chain attack, and what is the evidence?"

## Quickstart

Requires Node.js ≥ 20. There are no runtime dependencies.

```bash
npm install
npm test        # 52 tests, all green
npm run demo    # scans the committed risky fixture and prints the report
```

Scan any npm project directory:

```bash
npm run build
node dist/src/cli.js /path/to/project            # human-readable report
node dist/src/cli.js /path/to/project --json     # machine-readable report
node dist/src/cli.js /path/to/project --online   # also fetch registry metadata
node dist/src/cli.js /path/to/project --fail-on medium
node dist/src/cli.js /path/to/project --policy policy.json   # SPDX license gate
node dist/src/cli.js /path/to/project --online --require-provenance
node dist/src/cli.js /path/to/project --sbom     # CycloneDX 1.5 SBOM (subset) as JSON
node dist/src/cli.js /path/to/project --write-baseline baseline.json  # accept current findings
node dist/src/cli.js /path/to/project --baseline baseline.json        # gate only on new findings
node dist/src/cli.js /path/to/project --advisories osv.json          # match supplied OSV advisories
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
| `license-denied` | high | declared license expression fails the policy (deny list, allow-list miss, or denied copyleft) | the expression and the deciding reason per term |
| `license-unknown` | medium (high when policy `unknown` is `"deny"`) | license id not recognized, expression outside the supported SPDX subset, or no license declared under a policy | the expression and why it could not be recognized |
| `license-copyleft` | low | copyleft terms apply on every choosable branch and policy `copyleft` is `"warn"` (the default) | the expression and copyleft ids |
| `missing-provenance` | medium | provenance required (`--require-provenance` or policy) but no attestation is declared | whether metadata was absent or declared none |
| `provenance-mismatch` | high | attestation source repository differs from the declared repository | both repositories and the publisher, quoted |
| `known-vulnerability` | high (medium/low when the advisory labels itself MODERATE/LOW) | locked version falls inside a caller-supplied OSV advisory range (`--advisories osv.json`) | advisory id and aliases, affected span, fixed version, reference URL |

Every finding carries an `evidence` string quoting the concrete input that triggered it, so a human can re-check the signal instead of trusting the tool.

## Provenance and license policy

Two opt-in gates cover the release-integrity side of the tree.

**License policy.** Pass `--policy policy.json` (or `options.licensePolicy` in the library) with any of `allow`, `deny`, `unknown` (`"allow" | "warn" | "deny"`, default `"warn"`), `copyleft` (same actions, default `"warn"`), and `requireProvenance`. Declared licenses are read from the installed `package.json` (`license` string, `{ "type": … }` object, or the legacy `licenses` array, treated as an OR choice) or from registry metadata. Expressions use a deliberate SPDX subset — ids combined with `AND` / `OR` and parentheses, `AND` binding tighter — evaluated with real choice semantics: `(MIT OR GPL-3.0-only)` passes a policy that denies `GPL-3.0-only`, because the licensee can choose MIT, while `MIT AND GPL-3.0-only` fails it. Copyleft ids (GPL/LGPL/AGPL/MPL/EPL/EUPL and friends) are categorized; a copyleft warning fires only when copyleft applies on every choosable branch, and explicitly allowing an id overrides the copyleft action. Unrecognized ids and unparseable expressions (`SEE LICENSE IN …`, `WITH` exceptions) are named as `license-unknown`, never waved through. Malformed policy files fail closed: unknown keys, allow/deny overlap, and bad enum values exit `2` instead of scanning ungated.

Worked example — a two-package project (`mit-pkg` under MIT, `gpl-pkg` under GPL-3.0-only) against `{ "deny": ["GPL-3.0-only"] }`. Real output:

```text
npm-supply-chain-scan: 2 locked package(s) scanned
findings: 1 (high 1, medium 0, low 0, info 0)
[HIGH] license-denied gpl-pkg@1.0.0 — license: GPL-3.0-only — GPL-3.0-only is on the policy deny list
    gpl-pkg is licensed under terms the policy rejects (GPL-3.0-only).
```

The CLI exits `1` on that report, so the policy is a CI gate with no extra wiring.

**Provenance.** With `--require-provenance` (or `"requireProvenance": true` in the policy), packages whose registry metadata declares no provenance attestation are flagged `missing-provenance`; pair it with `--online` (which reads the registry's `dist.attestations` signal and the version's license) or with offline metadata fixtures through the library. When an attestation names a source repository, it is cross-checked against the declared `repository` after normalizing `git+https://…git`, SSH, and scp-like spellings; a disagreement is `provenance-mismatch` at high severity, with both repositories and the publisher quoted as evidence. This is a metadata-signal check, not cryptographic verification of the attestation bundle — it catches absent or inconsistent declarations, and says so.

## SBOM export

`--sbom` prints a CycloneDX 1.5 JSON software bill of materials built from the same inputs as the scan: one component per locked `name@version` (nested duplicates of different versions stay distinct, identical copies collapse), each with a package-url (`pkg:npm/%40types/node@26.6.12`), declared licenses read from the installed `package.json` or registry metadata, the lockfile integrity hash transcribed from base64 to CycloneDX hex, the HTTPS distribution URL, and `scope: "optional"` for dev dependencies. Dependency edges come from the lock entries' declared dependencies, resolved to the nearest enclosing `node_modules` copy the way Node resolves them, plus the root component's direct dependencies. Output ordering is deterministic. Export mode exits `0`: the SBOM is the product, findings do not gate it.

Fields with no source data are omitted and named in an `npm-supply-chain-scan:omitted-fields` property on the component instead of being invented. A recognized SPDX id becomes `{ "license": { "id": "MIT" } }`, a compound expression stays an `expression`, and unrecognized license text is carried verbatim as a license `name`. Pointed at this repository itself, the export lists 24 components; the first is:

```json
{
  "type": "library",
  "bom-ref": "pkg:npm/%40types/node@26.6.12",
  "name": "node",
  "purl": "pkg:npm/%40types/node@26.6.12",
  "scope": "optional",
  "group": "@types",
  "version": "26.6.12",
  "licenses": [{ "license": { "id": "MIT" } }],
  "hashes": [{ "alg": "SHA-512", "content": "87aeacd1e04e5377edd74887e38e6fcf9c6420dafba714ada98530aca0ec4cf952157f1ca6bf7936f3cbefffc45d1652587012e65850329fac4563b96b7b5e5e" }],
  "externalReferences": [{ "type": "distribution", "url": "https://registry.npmjs.org/@types/node/-/node-26.6.12.tgz" }]
}
```

This is a deliberate subset of CycloneDX: components, licenses, hashes, and dependency edges only — no vulnerabilities, services, or formulation. Hashes are transcribed from the lockfile, not recomputed from tarballs, so the SBOM evidences what the lockfile declares. The library exports `buildSbom` / `renderSbom` for embedding.

## Baseline diff mode (adopting the scanner on an existing project)

Pointing a scanner at a mature project usually surfaces a backlog of historical findings, and gating CI on all of them means CI is red forever — so nobody turns the gate on. Baseline mode fixes the adoption path: record today's findings once, then gate only on what is new.

```bash
node dist/src/cli.js /path/to/project --write-baseline baseline.json
node dist/src/cli.js /path/to/project --baseline baseline.json   # in CI
```

Each finding gets a stable fingerprint (SHA-256 over rule id, package name, version, and normalized evidence; evidence line numbers are stripped, so inserting a line above a script does not mint a "new" finding, while a version bump does). The baseline file is JSON: format version, generation timestamp, the sorted fingerprint set, and a human-readable entry per fingerprint. `--write-baseline` lists exactly which fingerprints an update adds and removes, so accepting new risk is a reviewable diff. `--baseline` reports three sections — new (these gate CI, exit code follows `--fail-on` on new findings only), existing (accepted in the baseline, counted and listed but never gating), and resolved since baseline (findings that disappeared: fixed, or the package left the tree). A malformed or missing baseline fails closed with exit code 2; it is never treated as empty or full.

Real output against the committed demo fixture, after writing its baseline:

```text
npm-supply-chain-scan: 3 locked package(s) scanned (baseline mode)
baseline diff: 0 new, 2 existing (accepted in baseline), 0 resolved since baseline
new findings (these gate CI):
  none
existing findings (in baseline, not gating):
  [HIGH] typosquat lodahs@1.0.0 — edit distance 1 from popular package "lodash"
  [MEDIUM] install-script lodahs@1.0.0 — scripts: (lockfile hasInstallScript)
resolved since baseline:
  none
```

A baseline is an explicit record that existing risks were reviewed and accepted for now. It does not make those risks disappear: existing findings stay visible in every report, and shrinking the baseline is the burn-down metric. The library exports `buildBaseline` / `parseBaseline` / `diffBaseline` / `exitCodeForDiff` / `fingerprintFinding` for embedding.

## OSV advisory matching

`--advisories osv.json` (or `advisories` in the library input) matches locked `name@version` pairs, including nested duplicate versions, against caller-supplied [OSV](https://ossf.github.io/osv-schema/) records: a single record, an array, or an OSV API `{ "vulns": [...] }` response. Range events follow OSV semantics exactly: `introduced` is inclusive (`"0"` means from the beginning), `fixed` is exclusive, `last_affected` is inclusive, and a package can be reintroduced after a fix. Explicit `versions` lists match exactly, withdrawn records never match, and non-npm ecosystems are ignored. Severity comes from the advisory's `database_specific.severity` label (CRITICAL/HIGH gate as high, MODERATE as medium, LOW as low; unlabeled advisories gate as high). Each finding quotes the advisory id, its CVE/GHSA aliases, the affected span, and the fixed version to upgrade to. Malformed advisory files fail closed with exit code 2.

This is offline matching against records you supply, for example an OSV.dev or GHSA export committed next to the lockfile. It does not fetch advisories and does not claim database completeness: no match means no *supplied* advisory covers the tree. The library exports `parseOsvAdvisories` / `matchAdvisories` / `compareVersions` for embedding.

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

- Heuristics are not a vulnerability database, and OSV matching covers only the records supplied via `--advisories`. A clean report means "no risk signals found", not "this tree is safe". Run `npm audit` for registry-backed known-vulnerability matching.
- The popular-package list is small and hand-curated (~100 names plus 16 scoped). Typosquats of packages outside the list are not detected.
- Install scripts are flagged, not judged: legitimate packages (native builds, binary downloads) use them too. The finding is a prompt to read the script.
- The scanner reads manifests; it does not execute install scripts, inspect tarball contents, or verify that a declared repository actually contains the published code.
- Malformed manifests fail closed with a named `TypeError` instead of silently scanning nothing.
- License evaluation covers an SPDX subset (ids with `AND` / `OR` and parentheses) and a hand-curated recognized-id list. It is a policy gate, not legal advice; unrecognized or unparseable license text is reported for a human to read.
- The SBOM export is a CycloneDX 1.5 subset (components, licenses, hashes, dependency edges). Hashes are transcribed from the lockfile, not recomputed from tarballs.
- A baseline records accepted risk; it is not evidence the risk is gone. Existing findings remain counted and listed in baseline mode.
- Provenance checks compare declared metadata signals (attestation presence, source-repository consistency). The attestation bundle itself is not fetched or cryptographically verified.

## Development

```bash
npm install
npm test          # builds, then runs node:test suites (52 tests)
npx tsc --noEmit  # strict typecheck
npm run demo      # fixture report + CI exit code
```

The typosquat threshold is pinned by a mutation check: widening the edit-distance limit from 2 to 4 in a scratch copy turns the false-positive guard tests red, which is how the guards earn their keep. The SPDX evaluator is pinned the same way: evaluating `OR` as `AND` in a scratch copy turns five license tests red.

## License

MIT. See [LICENSE](LICENSE). Security notes: [SECURITY.md](SECURITY.md).
