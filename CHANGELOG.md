# Changelog

## Unreleased

- OSV advisory matching: `--advisories osv.json` / library `advisories` input matches locked versions (nested duplicates included) against caller-supplied OSV records with exact event semantics (`introduced` inclusive, `fixed` exclusive, `last_affected` inclusive, reintroduction spans, explicit version lists, withdrawn records ignored). New `known-vulnerability` rule quotes advisory id, aliases, affected span, and fixed version; severity follows the advisory label, unlabeled records gate as high. Offline only: no advisory fetching, no completeness claim. Malformed advisory files fail closed (CLI exit 2).
- 9 new tests (52 total).

## 0.2.0

- Provenance signals: `missing-provenance` (medium, opt-in via `--require-provenance` or policy) and `provenance-mismatch` (high) when an attestation's source repository disagrees with the declared repository after URL-spelling normalization. `--online` now also reads the registry `dist.attestations` signal, publisher, and version license. Metadata-signal check only; the attestation bundle is not cryptographically verified.
- SPDX license policy gate: `--policy policy.json` / `options.licensePolicy` with allow/deny lists, unknown-license and copyleft actions, and real AND/OR choice semantics over a documented SPDX subset. Findings: `license-denied` (high), `license-unknown` (medium, high under `unknown: "deny"`), `license-copyleft` (low, only when copyleft is unavoidable). Malformed policies fail closed with named errors (CLI exit 2).
- 12 new tests (26 total), including an OR-as-AND mutation check that turns five license tests red in a scratch copy.

## 0.1.0

- Initial release: zero-dependency TypeScript CLI and library.
- Lockfile parsing for lockfileVersion 1, 2, and 3, with fail-closed errors on malformed manifests.
- Eight rules: typosquat (guarded Damerau-Levenshtein matching), install-script, missing-integrity, non-registry-source, lockfile-drift, new-package, single-maintainer, missing-repository. Every finding quotes its evidence.
- Human and JSON reports; CI exit codes with `--fail-on` severity gate.
- Offline by default; `--online` fetches registry metadata for age and maintainer signals.
- 14 tests including end-to-end CLI runs and an injected-fetch online test.
