# Changelog

## 0.1.0

- Initial release: zero-dependency TypeScript CLI and library.
- Lockfile parsing for lockfileVersion 1, 2, and 3, with fail-closed errors on malformed manifests.
- Eight rules: typosquat (guarded Damerau-Levenshtein matching), install-script, missing-integrity, non-registry-source, lockfile-drift, new-package, single-maintainer, missing-repository. Every finding quotes its evidence.
- Human and JSON reports; CI exit codes with `--fail-on` severity gate.
- Offline by default; `--online` fetches registry metadata for age and maintainer signals.
- 14 tests including end-to-end CLI runs and an injected-fetch online test.
