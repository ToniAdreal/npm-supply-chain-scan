# Changelog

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
