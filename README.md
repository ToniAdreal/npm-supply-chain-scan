# npm-supply-chain-scan

A zero-dependency TypeScript CLI that scans an npm project's `package.json` and `package-lock.json` for supply-chain risk signals: install scripts that run code at `npm install` time, typosquats of popular packages, missing source repositories, brand-new packages, single-maintainer packages, missing integrity hashes, and non-registry sources. Optional gates add provenance-attestation signals, offline DSSE/Sigstore attestation verification, SPDX license-policy checks, dependency-confusion detection for private scopes, and prebuilt-binary detection over caller-supplied tarball inventories.

It is a heuristic signal scanner, not a vulnerability database. It does not replace `npm audit`; it answers a different question: "does anything in this dependency tree look like the shape of a supply-chain attack, and what is the evidence?"

## Quickstart

Requires Node.js ≥ 20. There are no runtime dependencies.

```bash
npm install
npm test        # 164 tests, all green
npm run demo    # scans the committed risky fixture and prints the report
```

Scan any npm project directory:

```bash
npm run build
node dist/src/cli.js /path/to/project            # human-readable report
node dist/src/cli.js /path/to/project --json     # machine-readable report
node dist/src/cli.js /path/to/project --format sarif  # SARIF 2.1.0 for GitHub code scanning
node dist/src/cli.js /path/to/project --online   # also fetch registry metadata
node dist/src/cli.js /path/to/project --fail-on medium
node dist/src/cli.js /path/to/project --policy policy.json   # SPDX license gate
node dist/src/cli.js /path/to/project --online --require-provenance
node dist/src/cli.js /path/to/project --sbom     # CycloneDX 1.5 SBOM (subset) as JSON
node dist/src/cli.js /path/to/project --write-baseline baseline.json  # accept current findings
node dist/src/cli.js /path/to/project --baseline baseline.json        # gate only on new findings
node dist/src/cli.js /path/to/project --advisories osv.json          # match supplied OSV advisories
node dist/src/cli.js /path/to/project --advisories osv.json --epss epss.json --kev kev.json  # prioritized remediation queue
node dist/src/cli.js /path/to/project --require-provenance --attestations attestations.json  # verify supplied DSSE bundles offline
node dist/src/cli.js /path/to/project --private-scope @acme --private-registry https://npm.acme.example  # dependency-confusion gate
node dist/src/cli.js /path/to/project --scorecards scorecards.json  # OpenSSF Scorecard posture gate
node dist/src/cli.js /path/to/project --tarball-inventories inventories.json  # prebuilt-binary detection
```

Exit codes: `0` when no finding is at or above the `--fail-on` severity (default `high`), `1` when findings trip the gate, `2` for usage or I/O errors (for example, no `package-lock.json` in the directory). That makes the scanner a one-line CI gate.

## Example report

`npm run demo` scans `fixtures/demo-project`, a three-package fixture whose lockfile contains the classic typosquat `lodahs` with an install script. Real output:

```text
npm-supply-chain-scan: 3 locked package(s) scanned
findings: 2 (high 1, medium 1, low 0, info 0)
[HIGH] typosquat lodahs@1.0.0 — edit distance 1 from popular package "lodash"
    lodahs looks like a typosquat of lodash; verify this is the package you meant to install.
    path: demo-project > lodahs@1.0.0 (direct dependency) — remediation: lodahs is a direct dependency; upgrade or remove it in package.json
[MEDIUM] install-script lodahs@1.0.0 — scripts: (lockfile hasInstallScript)
    lodahs runs code during install; review the script before trusting this dependency.
    path: demo-project > lodahs@1.0.0 (direct dependency) — remediation: lodahs is a direct dependency; upgrade or remove it in package.json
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
| `attestation-signature-invalid` | high | no DSSE signature verifies against the pinned key (or no trust anchor was supplied) over the recomputed PAE | the verification failure, quoted |
| `attestation-subject-mismatch` | high | in-toto subject does not name the locked package, or its digest differs from the lockfile integrity | subject name and both digests |
| `attestation-predicate-unsupported` | high | predicateType is not on the allowlist (SLSA provenance, npm publish) | the predicateType and the allowlist |
| `attestation-malformed` / `attestation-identity-mismatch` | high | envelope/statement is not well-formed DSSE/in-toto, or the bundle certificate SAN is not the expected identity | the structural defect or the SANs found |
| `dependency-confusion` | high | package under a declared-private scope/name resolves from a public registry host, or `.npmrc` pins a private scope to a public registry | the resolved URL / `.npmrc` mapping, quoted |
| `private-registry-unpinned` | medium | private scope has no `.npmrc` registry mapping (or unscoped private name) while the default registry is public, so a higher public version would shadow the internal package | the missing mapping and the effective default registry |
| `private-registry-mismatch` | medium | private package resolves from a host that is neither public nor an expected private registry, has no `resolved` URL, or its scope is pinned to an unexpected host | the resolved URL / mapping and the expected hosts |
| `bundled-binary` | medium (high when magic bytes hide behind a non-binary name) | caller-supplied tarball inventory lists a native executable, shared library, Node addon, or wasm module (`BUNDLED_BINARY`) | path, size, and extension/magic classification |
| `binary-without-source` | high | binaries ship with no native source (`.c`/`.cc`/`.cpp`/`.h`/`.rs`/`.go`/`binding.gyp`) in the inventory | the binary paths and the missing source kinds |
| `binary-download` | high (plain HTTP or no checksum named) / medium (HTTPS with checksum named) | install-lifecycle script references an external download URL (`BINARY_DOWNLOAD`) | script name, URLs, download tool, checksum state |
| `binary-exempted` | info | a bundled binary is covered by a named, unexpired per-file exemption | justification, author, and expiry of the waiver |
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

**Provenance.** With `--require-provenance` (or `"requireProvenance": true` in the policy), packages whose registry metadata declares no provenance attestation are flagged `missing-provenance`; pair it with `--online` (which reads the registry's `dist.attestations` signal and the version's license) or with offline metadata fixtures through the library. When an attestation names a source repository, it is cross-checked against the declared `repository` after normalizing `git+https://…git`, SSH, and scp-like spellings; a disagreement is `provenance-mismatch` at high severity, with both repositories and the publisher quoted as evidence. This is a metadata-signal check — it catches absent or inconsistent declarations. Cryptographic verification of a supplied bundle is the next section.

## Attestation verification (offline DSSE / Sigstore subset)

`--attestations attestations.json` (or `attestations` in the library input) verifies caller-supplied provenance bundles with no network access. The file maps package names to either a raw DSSE envelope / Sigstore bundle, or a wrapper carrying the bundle plus its trust anchor:

```json
{
  "provenance-demo-pkg": {
    "bundle": { "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": { "...": "..." }, "dsseEnvelope": { "...": "..." } },
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  }
}
```

Verification recomputes the DSSE pre-authentication encoding (PAE) byte-exactly and checks at least one signature against the pinned public key (Ed25519, ECDSA, or RSA via `node:crypto`), parses the in-toto Statement, requires its `predicateType` to be on an allowlist (SLSA provenance v1/v0.2 and the npm publish attestation by default), and binds a subject to the locked package: the subject must name `name@version` (purl forms included) and its digest must equal the lockfile `integrity` hash after base64-to-hex conversion. Any mismatch fails closed as a named high-severity finding. A verified attestation satisfies `--require-provenance` even without registry metadata; a supplied-but-invalid one reports its attestation finding instead of `missing-provenance`. Attestations keyed to packages absent from the lockfile, and malformed attestation files, exit `2` rather than scanning ungated.

Worked example — a validly signed statement whose subject digest was swapped after signing. Real output:

```text
npm-supply-chain-scan: 1 locked package(s) scanned
findings: 2 (high 2, medium 0, low 0, info 0)
[HIGH] attestation-signature-invalid provenance-demo-pkg@1.0.0 — no DSSE signature verifies against the pinned public key(s) over the recomputed PAE
    provenance-demo-pkg carries a supplied attestation that does not verify (attestation-signature-invalid); do not trust this tarball's provenance.
[HIGH] attestation-subject-mismatch provenance-demo-pkg@1.0.0 — subject "pkg:npm/provenance-demo-pkg@1.0.0" sha512 digest 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 != lockfile integrity digest 9b9c018315486558bfbda43f8989bf9395ac88564a9bdc1b8adc3ebb752d0048d784a3891145c7f435f70370b4a04be3ab980639cbc126373e0106638a184eed
    provenance-demo-pkg carries a supplied attestation that does not verify (attestation-subject-mismatch); do not trust this tarball's provenance.
```

The trust anchor matters: a leaf certificate inside a bundle proves nothing by itself, because anyone can mint one. So bundle-certificate verification is off by default — pin `publicKeyPem`, or explicitly set `allowBundleCertificate: true` (with `expectedIdentity` to pin the certificate SAN) and accept the residual risk. This is an offline subset, not full Sigstore verification: the Rekor transparency log, the Fulcio certificate chain, and signing time are not checked, and every verdict names those gaps in its `unsupported` list instead of implying them. The library exports `verifyAttestation` / `dssePae` / `parseAttestationsFile` for embedding.

## Dependency-confusion gate

Internal packages are usually served by a private registry under a private scope (`@acme/...`). If that scope is not pinned to the private registry in `.npmrc`, the installer falls back to the public npm registry, where anyone can publish a same-named package with a higher version and have it installed instead. Declare what is private and the scanner checks the three places the truth is recorded:

```bash
node dist/src/cli.js /path/to/project --private-scope @acme --private-registry https://npm.acme.example
node dist/src/cli.js /path/to/project --private-package acme-internal-lib --private-registry https://npm.acme.example
```

`--private-scope` / `--private-package` / `--private-registry` are repeatable. The project's own `.npmrc` is read for scope pinning (`--npmrc path` overrides); only `registry=` and `@scope:registry=` lines are parsed, so auth tokens in the same file never enter findings or error messages. A private package whose lockfile `resolved` URL points at a public registry host (`registry.npmjs.org` by default, extensible via `publicRegistryHosts` in the library policy) is `dependency-confusion` at high severity, including nested copies; a private scope explicitly mapped to a public registry flags at config level even when today's lockfile is clean. A scope with no mapping while the default registry is public (or unset, since npm defaults to public) is `private-registry-unpinned`, and unscoped private names get the same warning because no scope mapping can pin them. Resolving from an unexpected third host, or recording no `resolved` URL at all, is `private-registry-mismatch`. Malformed policies and conflicting `.npmrc` mappings fail closed with exit `2`.

Real output against a two-package project whose `@acme/widgets` was locked from the public registry at version 9.9.9:

```text
npm-supply-chain-scan: 2 locked package(s) scanned
findings: 1 (high 1, medium 0, low 0, info 0)
[HIGH] dependency-confusion @acme/widgets@9.9.9 — resolved: https://registry.npmjs.org/@acme/widgets/-/widgets-9.9.9.tgz (public registry host registry.npmjs.org)
    @acme/widgets is declared private but the lockfile resolves it from the public registry; this is the dependency-confusion shape — verify who published that tarball.
```

This is an offline origin check, not a registry lookup: it cannot tell whether a same-named package exists on the public registry today, and it only protects names and scopes you declare private. The library exports `checkDependencyConfusion` / `parseDependencyConfusionPolicy` / `parseNpmrc` for embedding.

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

## Dependency-path explanation and remediation

A package-level finding is only half an answer when the package is transitive: "vuln@1.0.0 is affected by GHSA-…" still leaves the reader to work out who pulled it in and which direct dependency to upgrade. So every package-level finding now carries a `dependencyPath`: the shortest introduction path from the project root through the lockfile's declared dependency graph, whether the copy is a direct or transitive dependency, the direct ancestor that brings it in, and a named remediation. The graph is built from lockfileVersion 1, 2, and 3 alike; nested copies of one name at different versions are distinct nodes keyed by lockfile path, and declared names resolve to the nearest enclosing `node_modules` copy the way Node resolves them. Shortest paths are breadth-first, with equal-length ties broken to the lexicographically smallest path so reports are deterministic. For `known-vulnerability` findings the remediation uses the advisory's fixed version: a direct dependency is told its upgrade target, a transitive copy names the direct ancestor to upgrade (to a release that pulls the fixed version, or pin an override — the scanner does not claim the ancestor upgrade is guaranteed to do so). A locked copy no declaration reaches is reported as an orphan with no invented path, and `lockfile-drift` findings carry no path at all, since their package is absent from the graph. The path is deliberately excluded from the baseline fingerprint: the same vulnerable copy arriving through a different ancestor after a refactor is the same accepted risk, not a new finding.

Worked example — a project whose direct dependency `alpha` pulls in the vulnerable `vuln@1.0.0`, scanned with a supplied OSV advisory fixed in 1.2.3. Real output:

```text
npm-supply-chain-scan: 2 locked package(s) scanned
findings: 1 (high 1, medium 0, low 0, info 0)
[HIGH] known-vulnerability vuln@1.0.0 — GHSA-test-0001 affects >=0 <1.2.3; fixed in 1.2.3
    vuln@1.0.0 is affected by GHSA-test-0001: Prototype pollution in vuln Upgrade to 1.2.3 or later.
    path: demo > alpha@1.0.0 > vuln@1.0.0 (transitive) — remediation: upgrade direct dependency alpha@1.0.0 to a release that pulls vuln 1.2.3 or later, or pin vuln with an override
```

The same explanation is in the JSON report under each finding's `dependencyPath` (structured `path` steps, `directAncestor`, `lockPath`), and in baseline mode's new-findings section. The library exports `explainDependencyPaths` / `buildDependencyGraph` / `remediationFor` / `formatDependencyPath` for embedding.

## Minimal upgrade plan

Per-finding remediation names one action per finding, so a direct dependency pulling in three vulnerable packages reads as three chores, and two advisories against one direct dependency read as two different targets. `--upgrade-plan` (with `--advisories`, human format) collapses the advisory findings into the smallest ordered set of actions: findings sharing one direct ancestor merge into a single step listing every transitive package that must reach its fixed version; a direct dependency with several advisories gets one target, the smallest version satisfying every fixed version (each fixed version is a lower bound, so that is their maximum); a vulnerable copy reachable through two or more direct ancestors becomes a named `override` pin step, because upgrading any one ancestor leaves the other paths vulnerable; and findings no upgrade can clear are named unresolvable with a reason (`no-fixed-version`, `orphan`, `not-in-lockfile`, `fixed-version-not-above-locked`) instead of being dropped. Steps sort safest-first: non-breaking before breaking, then by findings eliminated, then by name. Breaking follows semver from the locked version to the required version, including the 0.x rule that a minor bump may break. With `--baseline`, only new findings are planned and baseline-existing ones are counted as skipped; the exit code still comes from the scan or baseline diff, unchanged.

Worked example — `alpha` pulls in two vulnerable packages, `beta` is itself vulnerable across a major. Real output (plan section only):

```text
upgrade plan: 2 step(s) clearing 3 of 3 finding(s), 1 breaking
  1. [upgrade-ancestor] upgrade direct dependency alpha@1.4.0 to a release that pulls other 2.1.0 or later, vuln 1.3.0 or later, or pin the transitive package(s) with an override (minor; 2 finding(s); GHSA-1111, GHSA-2222)
       requires other@2.0.0 -> 2.1.0 or later (minor; GHSA-2222)
       requires vuln@1.0.0 -> 1.3.0 or later (minor; GHSA-1111)
  2. [upgrade-direct] upgrade direct dependency beta@1.0.0 to 2.0.0 or later (BREAKING; 1 finding(s); GHSA-3333)
```

The plan is computed from the lockfile graph and the supplied fixed versions only: it does not query a registry, so an ancestor step cannot name which ancestor release pulls the fixed transitive version, and nothing is edited for you. The library exports `planUpgrades` / `renderUpgradePlan` / `upgradeFindingsFromMatches` / `breakingLevelBetween` for embedding; `onlyNew` planning requires a baseline fingerprint on every finding and fails closed without one.

## EPSS / CISA KEV prioritization

Severity alone makes an unworkable queue: every advisory gates high, so nothing is first. `--epss epss.json` and `--kev kev.json` (with `--advisories`, human format) re-order the advisory matches into a remediation queue using two caller-supplied offline feeds: FIRST EPSS exploitation probability (the API `{ "data": [...] }` shape, a bare array, or a CVE-keyed map) and the CISA Known Exploited Vulnerabilities catalog (`{ "vulnerabilities": [...] }`). Tiers are strongest-signal-wins: **P0** (1-day SLA) is KEV-listed with known ransomware use or a passed KEV due date; **P1** (7 days) is KEV-listed at all or EPSS >= 0.5; **P2** (30 days) is EPSS >= 0.1 or high severity without enrichment to downgrade it; **P3** (90 days) is the rest. Each entry carries an explainable 0-100 composite (severity 40/25/10 + EPSS x 40 + 20 when KEV-listed), its SLA due date, and the reasons in strongest-first order. A CVE with no supplied EPSS score is named as unscored, never read as zero risk, and an advisory with no CVE id is counted as unenrichable rather than dropped. Malformed or conflicting enrichment files fail closed with exit code 2 before any report prints.

Worked example — two advisories, one KEV-listed with ransomware use and EPSS 0.85, one quiet (queue section only, run 2026-12-30):

```text
prioritized remediation queue: 2 finding(s) (P0 1, P1 0, P2 0, P3 1)
  1. [P0] vuln@1.0.0 GHSA-test-0001 score 94 — SLA due 2026-12-31 (1d); upgrade to 1.2.3 or later
       CISA KEV listed (CVE-2026-0060, added 2026-12-15) — known exploited in the wild; known ransomware campaign use; KEV due date 2027-01-05; EPSS 0.850 for CVE-2026-0060 (98.0th percentile); high advisory severity
  2. [P3] other@2.0.0 GHSA-test-0002 score 25.08 — SLA due 2027-03-30 (90d); upgrade to 2.1.0 or later
       EPSS 0.002 for CVE-2026-0061 (20.0th percentile); medium advisory severity
```

Nothing is fetched: absence from a supplied KEV catalog means "not in the catalog you supplied", not "never exploited", and the exit code still comes from the scan gate. The library exports `prioritizeFindings` / `parseEpssScores` / `parseKevCatalog` / `renderPrioritization` for embedding.

## VEX statements and suppression governance

An advisory match says a locked version is in a vulnerable range; a VEX (Vulnerability Exploitability eXchange) statement is an analyst's judgment about that match in this product. `--vex vex.json` (with `--advisories`, human format) evaluates statements against the matches and turns the gate off for exactly the findings a current, justified `not_affected` statement covers — suppressed findings stay listed and named, never silently dropped. Governance is fail-closed: `not_affected` without a justification code (`component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`) is refused at parse time; an expired statement stops suppressing and the alert returns named `VEX_EXPIRED` (the expiry instant itself is already expired); a `not_affected` claim on a CISA KEV-listed CVE (when `--kev` is supplied) is a named `VEX_KEV_CONFLICT` and does not suppress; `under_investigation` still gates and ages into `VEX_INVESTIGATION_OVERDUE` past a 30-day budget; a `fixed` claim against a version that still matches is `VEX_FIXED_BUT_MATCHED`. The newest statement covering a match governs, same-timestamp disagreement fails closed, and statements covering no current match are listed as orphans to prune. With `--epss`/`--kev`, suppressed findings leave the prioritization queue and overdue investigations or KEV conflicts bump one tier. In the library, VEX composes with the baseline in a pinned order (VEX first, baseline second, both suppressors named, VEX alerts visible either way).

`--write-vex vex.json --vex-author you@example.com` drafts `under_investigation` statements (with a 30-day expiry) for uncovered matches and merges them into the file without clobbering judgments already recorded; analysts then edit status and justification. Input accepts an OpenVEX-shaped document (`vulnerability.name`, `products[].@id` npm purls) or a flat statement array; export is OpenVEX-shaped with `x-author` / `x-expires-at` governance extensions, and export-then-reimport is lossless.

Worked example — one justified suppression, one stale investigation (VEX section only, run 2026-12-31):

```text
VEX governance: 2 advisory match(es), 1 gating, 1 suppressed by VEX, 0 by baseline, 0 uncovered, 1 governance alert(s)
  [GATES] other@2.0.0 GHSA-test-0002 — under_investigation — VEX_INVESTIGATION_OVERDUE
       VEX under_investigation by analyst@example.com for 60d (budget 30d) — overdue, escalate the judgment; gates
  [suppressed (vex)] vuln@1.0.0 GHSA-test-0001 — not_affected
       VEX not_affected (vulnerable_code_not_in_execute_path) by analyst@example.com: parser entry point is never imported — valid until 2027-03-01T00:00:00.000Z
```

The library exports `parseVexStatements` / `evaluateVex` / `draftVexStatements` / `renderVexDocument` / `applyVexToQueue` / `renderVexEvaluation` for embedding.

## OpenSSF Scorecard ingestion gate

`--scorecards scorecards.json` (human format) gates locked packages on OpenSSF Scorecard results the caller already collected — from the Scorecard API, a CI artifact, or anywhere else; this tool never fetches them and never recomputes the aggregate, because Scorecard's weighting is Scorecard's to change. The file is `{ policy, scorecards: [{ package, expectedRepo?, scorecard }] }` (a bare entry array, or a package-to-scorecard map, also parse). Defaults: aggregate at least 6, `Dangerous-Workflow` must be 10, `Vulnerabilities` and `Maintained` at least 1, scorecards at most 90 days old, and coverage required for every locked package. Supplying `checkMinimums` replaces the default check minimums entirely.

The gate fails closed, with every violation named: a missing scorecard gates (`SCORECARD_MISSING`, absence of evidence is not good posture), a scorecard for a different repository than the package's expected/declared one does not count (`SCORECARD_REPO_MISMATCH`, with `git+https://`, `git@`, `.git`, and case spellings normalized), stale and future-dated cards gate (`SCORECARD_STALE` / `SCORECARD_FUTURE_DATED`), an inconclusive `-1` on a minimum-bearing check gates instead of being averaged away (`SCORECARD_CHECK_INCONCLUSIVE`, downgradable to a warning in policy), and a minimum-bearing check absent from the card gates (`SCORECARD_CHECK_MISSING`). Unknown check names warn without gating, so a newer Scorecard does not break the gate. The newest card per package governs; two same-date cards that disagree fail closed. The only way past a violation is a waiver naming the package, the exact violation (and check, for check-level violations), a justification, an author, and an expiry — an expired waiver stops waiving and is named. Entries matching no locked package are listed as orphans.

Worked example — one failing posture, one waived internal package (run 2027-01-01):

```text
scorecard gate: 2 package(s) evaluated, 0 pass, 1 fail, 1 waived, 0 missing, 1 gating
[FAIL] widget@1.2.3 — aggregate 4.2 (github.com/acme/widget, 2026-12-15, 17 day(s) old)
    gating SCORECARD_AGGREGATE_BELOW_MIN: aggregate score 4.2 is below the minimum 6 (github.com/acme/widget)
    gating SCORECARD_CHECK_BELOW_MIN/Dangerous-Workflow: check Dangerous-Workflow scored 0, below the policy minimum 10 — pull_request_target with checkout
    inconclusive checks: Fuzzing
[WAIVED] left-pad@1.3.0
    waived SCORECARD_MISSING: no scorecard supplied for left-pad; absence of evidence gates (waived by platform@example.com)
```

The library exports `parseScorecardFile` / `evaluateScorecards` / `renderScorecardGate` / `exitCodeForScorecardGate` / `normalizeRepoRef` for embedding.

## SARIF export (GitHub code scanning)

`--format sarif` (or `renderSarif` / `buildSarif` in the library) renders the report as [SARIF 2.1.0](https://sarifweb.azurewebsites.net/), the format GitHub code scanning and enterprise SIEMs ingest, so findings land in the repository Security tab instead of only in CI logs. Rule ids are the scanner's own stable ids, listed in the tool driver only when they fired; severity maps to SARIF level as high=`error`, medium=`warning`, low=`note`, info=`none` (this scanner has no critical severity; advisory CRITICAL labels already gate as high). Each result's `partialFingerprints` value is the baseline fingerprint verbatim, so re-uploads dedupe against the same alerts and a baseline-accepted finding keeps one identity across both systems. With `--baseline`, results are additionally marked `baselineState: "unchanged"` or `"new"` and the exit code still comes from the baseline diff; without it, `--fail-on` gates exactly as in human/JSON mode. Output carries no timestamps and renders byte-identical for the same report, and an empty report is a valid empty log, so uploading a clean scan clears this tool's prior alerts.

The location is the lockfile record, not a source line: the artifact URI is the scanned `package-lock.json` (repository-relative when you scan a subdirectory), `region.startLine` is a file-level anchor because SARIF consumers require a region, and the snippet plus result properties carry the actual lock path (`node_modules/...`), the dependency path, and the remediation. No line number inside the lockfile is claimed.

Worked example — the committed fixture, real output (trimmed):

```bash
node dist/src/cli.js fixtures/demo-project --format sarif > results.sarif
# exit code 1: the high typosquat trips the default gate
```

```json
{
  "ruleId": "typosquat",
  "level": "error",
  "message": { "text": "lodahs looks like a typosquat of lodash; verify this is the package you meant to install. Evidence: edit distance 1 from popular package \"lodash\" path: demo-project > lodahs@1.0.0 (direct dependency) — remediation: lodahs is a direct dependency; upgrade or remove it in package.json" },
  "partialFingerprints": { "npm-supply-chain-scan/fingerprint/v1": "d79dfa8c50bfc4b4ebf5452cb5d662bb" }
}
```

Uploading is your CI's step, for example with the codeql-action (this scanner only writes the file; it does not upload anything itself):

```yaml
- run: node dist/src/cli.js . --format sarif > results.sarif
  continue-on-error: true   # findings exit 1; the upload should still run
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
    category: npm-supply-chain-scan
```

## Typosquat guards

Naive edit-distance matching false-positives constantly, so the matcher refuses to flag when:

- the name exactly matches a popular package;
- the name is shorter than 4 characters (distance is meaningless there);
- the name is a popular package plus a `-` suffix (`lodash-es`, `react-dom` are legitimate variant patterns);
- the name is scoped and the scope does not match a scoped popular target (`@types/node` is never compared with unscoped names, while `@types/nod` still flags against `@types/node`);
- candidate and target differ in their first character (`fine` is distance 2 from `vite`, and is not a typosquat of it).

## Prebuilt-binary detection

`--tarball-inventories inventories.json` (or `tarballInventories` in the library input) judges tarball file lists the caller recorded from the published packages — paths, sizes, optional leading magic bytes as hex, install-script text, and attestation state — because source review stops at an opaque binary. A bundled native executable, shared library (versioned `.so.N` included), Node addon, or WebAssembly module is `bundled-binary` (`BUNDLED_BINARY`, medium), detected by extension or by magic bytes (ELF, PE/MZ, Mach-O, wasm); magic wins over the name, so an ELF hiding behind a `.js` filename gates high as a disguised binary, while `.bin` shims are deliberately not flagged. Binaries with no native source (`.c`/`.cc`/`.cpp`/`.h`/`.rs`/`.go`/`binding.gyp`) anywhere in the inventory escalate to `binary-without-source` (high): a JS loader is not source for the binary it loads. An install-lifecycle script referencing an external download URL is `binary-download` (`BINARY_DOWNLOAD`): plain HTTP, or no checksum verification named in the script, gates high; HTTPS with a checksum named gates medium, since the bytes still arrive outside the lockfile integrity hash.

Downgrades are explicit and named. A caller-declared verified attestation (`attestation: { verified: true }`, e.g. a DSSE bundle the attestation gate already checked) drops each binary finding one severity step and is quoted in the evidence; a merely claimed attestation downgrades nothing, and no attestation downgrades an install-time download, which provenance does not cover. A per-file exemption (`exemptions: [{ package, path, justification, author, expiresAt }]`) suppresses that file's finding and emits an info `binary-exempted` finding naming the waiver, so it stays visible in human, JSON, SARIF, and baseline modes; an expired exemption suppresses nothing and the returning finding names it (`EXEMPTION_EXPIRED`). Combination order is pinned: exemptions first, attestation downgrade second, baseline acceptance last by fingerprint; VEX statements judge advisory matches only and never suppress binary findings. Inventories naming packages absent from the lockfile, or a version other than the locked one, fail closed (exit 2), as do malformed inventories.

Worked example — `native-widget@1.2.3` ships a prebuilt `.node` addon with no native source, and its `postinstall` downloads a tarball. Real output:

```text
npm-supply-chain-scan: 1 locked package(s) scanned
findings: 3 (high 2, medium 1, low 0, info 0)
[HIGH] binary-download native-widget@1.2.3 — BINARY_DOWNLOAD in postinstall script: https://releases.example.com/widget-v1.2.3.tar.gz via node-pre-gyp; HTTPS but no checksum verification named in the script
    native-widget@1.2.3 downloads code at install time in its postinstall script; those bytes were never in the tarball and are outside the lockfile integrity hash.
    path: demo > native-widget@1.2.3 (direct dependency) — remediation: native-widget is a direct dependency; upgrade or remove it in package.json
[HIGH] binary-without-source native-widget@1.2.3 — BUNDLED_BINARY without native source: prebuilds/linux-x64/widget.node; no .c/.cc/.cpp/.h/.rs/.go or binding.gyp in the inventory
    native-widget@1.2.3 ships prebuilt binaries with no corresponding native source in the tarball, so nothing in the package shows what the binaries were built from.
    path: demo > native-widget@1.2.3 (direct dependency) — remediation: native-widget is a direct dependency; upgrade or remove it in package.json
[MEDIUM] bundled-binary native-widget@1.2.3 — BUNDLED_BINARY prebuilds/linux-x64/widget.node, 204800 bytes: Node native addon by extension, magic bytes 7f454c4602010100 confirm ELF
    native-widget@1.2.3 ships the prebuilt binary prebuilds/linux-x64/widget.node; opaque binaries bypass source review entirely.
    path: demo > native-widget@1.2.3 (direct dependency) — remediation: native-widget is a direct dependency; upgrade or remove it in package.json
```

The library exports `parseTarballInventories` / `checkPrebuiltBinaries` / `classifyTarballFile` for embedding.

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
- Prebuilt-binary detection judges caller-recorded tarball inventories and magic bytes only: it does not download tarballs, unpack archives, or disassemble binaries, so a clean inventory recorded for a dirty tarball reports clean. `cafebabe` magic is reported as Mach-O fat / Java class because the two share the signature.
- Dependency-confusion checks cover only declared-private names/scopes and recorded origins (lockfile `resolved` URLs, `.npmrc` registry mappings). Whether a shadowing package exists on the public registry right now needs a network lookup this tool does not do.
- Malformed manifests fail closed with a named `TypeError` instead of silently scanning nothing.
- Dependency paths follow the lockfile's recorded declarations (`dependencies` / `optionalDependencies`), not a runtime module-loading graph: `peerDependencies` do not introduce a package and are not edges, and an orphan lock entry is named as such rather than given an invented path.
- License evaluation covers an SPDX subset (ids with `AND` / `OR` and parentheses) and a hand-curated recognized-id list. It is a policy gate, not legal advice; unrecognized or unparseable license text is reported for a human to read.
- The SBOM export is a CycloneDX 1.5 subset (components, licenses, hashes, dependency edges). Hashes are transcribed from the lockfile, not recomputed from tarballs.
- SARIF locations anchor on the lockfile as a whole (`startLine` 1) with the lock path in the snippet and properties; they are not source-line locations, and uploading to code scanning is the caller's CI step, not something this tool does.
- EPSS/KEV prioritization orders supplied advisory matches against supplied enrichment files only; unscored CVEs and advisories without CVE ids are named, not assumed safe, and KEV absence is catalog-relative.
- Scorecard gating judges supplied Scorecard JSON only: scores are transcribed, never fetched or recomputed, and a passing gate means the supplied cards meet policy, not that the repositories are secure today. Repository identity is string-normalized comparison, not proof the package was built from that repository (that is what provenance attestation is for).
- VEX is the exchange and governance layer for analyst exploitability judgments, not a judge of them: this tool checks that a suppression is justified, current, and uncontradicted by the supplied KEV catalog, never that the underlying claim is true. A KEV conflict can only be detected when `--kev` is supplied.
- The upgrade plan merges findings by direct ancestor and names minimal targets from supplied fixed versions; it does not query a registry, name the ancestor release that pulls a fixed transitive version, or edit package.json.
- A baseline records accepted risk; it is not evidence the risk is gone. Existing findings remain counted and listed in baseline mode.
- Provenance metadata checks compare declared signals (attestation presence, source-repository consistency). Supplied attestation bundles are verified offline as a DSSE/in-toto subset against a caller-pinned key; Rekor transparency-log entries, the Fulcio certificate chain, and signing time are not verified, and bundles are never fetched.

## Development

```bash
npm install
npm test          # builds, then runs node:test suites (164 tests)
npx tsc --noEmit  # strict typecheck
npm run demo      # fixture report + CI exit code
```

The typosquat threshold is pinned by a mutation check: widening the edit-distance limit from 2 to 4 in a scratch copy turns the false-positive guard tests red, which is how the guards earn their keep. The SPDX evaluator is pinned the same way: evaluating `OR` as `AND` in a scratch copy turns five license tests red.

## License

MIT. See [LICENSE](LICENSE). Security notes: [SECURITY.md](SECURITY.md).
