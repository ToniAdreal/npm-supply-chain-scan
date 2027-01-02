import { fingerprintFinding } from "./baseline.js";
import { formatDependencyPath, type DependencyPathExplanation } from "./paths.js";
import type { Finding, RuleId, ScanReport, Severity } from "./scan.js";

/**
 * SARIF 2.1.0 export for GitHub code scanning (and any other SARIF
 * consumer, e.g. an enterprise SIEM ingesting static-analysis results).
 *
 * Mapping discipline:
 * - Rule ids are the scanner's own stable rule ids, unchanged, so a
 *   code-scanning alert, a baseline entry, and a human report line all
 *   name the same rule.
 * - `partialFingerprints` reuses the baseline fingerprint verbatim
 *   (same function, same value): re-uploading the same scan dedupes
 *   against the same alerts, and an accepted baseline finding is the
 *   same identity in both systems.
 * - Severity maps to SARIF level as high=error, medium=warning,
 *   low=note, info=none. This scanner has no "critical" severity;
 *   advisory CRITICAL labels already gate as high upstream.
 * - The location is the lockfile record, not a source line: the
 *   artifact URI names the lockfile, `region.startLine` is a
 *   file-level anchor (1) because SARIF consumers such as GitHub
 *   require a region, and the snippet plus properties carry the
 *   actual lock path (`node_modules/...`) the finding came from.
 *   No line number inside the lockfile is claimed.
 * - Output is deterministic: no timestamps, rules sorted by id,
 *   results in report order. The same report renders byte-identical
 *   SARIF on every run, so CI can diff or cache it.
 */

export const SARIF_VERSION = "2.1.0" as const;
export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
/** partialFingerprints key; the value is the baseline fingerprint. */
export const SARIF_FINGERPRINT_KEY = "npm-supply-chain-scan/fingerprint/v1";

export type SarifLevel = "error" | "warning" | "note" | "none";

const LEVEL_BY_SEVERITY: Record<Severity, SarifLevel> = {
  high: "error",
  medium: "warning",
  low: "note",
  info: "none",
};

/** SARIF level for a finding severity (high=error, medium=warning, low=note, info=none). */
export function sarifLevelForSeverity(severity: Severity): SarifLevel {
  const level = LEVEL_BY_SEVERITY[severity];
  if (level === undefined) {
    throw new TypeError(`npm-supply-chain-scan: unknown severity ${JSON.stringify(severity)}`);
  }
  return level;
}

interface RuleMeta {
  name: string;
  shortDescription: string;
  fullDescription: string;
  defaultLevel: SarifLevel;
  tags: string[];
}

/**
 * Rule catalog: one entry per scanner rule, descriptions kept in step
 * with the README rules table. `defaultLevel` is the rule's usual
 * severity; each result carries its own level, which wins when a
 * rule fires above or below its usual severity (for example
 * `non-registry-source` is high over plain HTTP, medium otherwise).
 */
const RULE_CATALOG: Record<RuleId, RuleMeta> = {
  "install-script": {
    name: "InstallScript",
    shortDescription: "Package runs an install script",
    fullDescription:
      "The package declares a preinstall, install, or postinstall script, so code from it runs at npm install time. Legitimate packages use install scripts too; the finding is a prompt to read the script.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "install-script"],
  },
  typosquat: {
    name: "Typosquat",
    shortDescription: "Package name looks like a typosquat of a popular package",
    fullDescription:
      "The package name is within Damerau-Levenshtein distance 2 of a curated popular-package name, after false-positive guards. Verify this is the package you meant to install.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "typosquatting"],
  },
  "missing-repository": {
    name: "MissingRepository",
    shortDescription: "Package declares no source repository",
    fullDescription:
      "No repository field is declared where a metadata source would declare one, so the published code cannot be traced to a public source tree.",
    defaultLevel: "note",
    tags: ["security", "supply-chain", "provenance"],
  },
  "new-package": {
    name: "NewPackage",
    shortDescription: "Package was first published recently",
    fullDescription:
      "The package was first published less than the configured number of days before the scan. Brand-new packages have had little community review.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain"],
  },
  "single-maintainer": {
    name: "SingleMaintainer",
    shortDescription: "Package has exactly one maintainer",
    fullDescription:
      "Exactly one maintainer can publish new versions, so a single compromised or coerced account controls the package.",
    defaultLevel: "note",
    tags: ["security", "supply-chain"],
  },
  "missing-integrity": {
    name: "MissingIntegrity",
    shortDescription: "Lockfile entry has no integrity hash",
    fullDescription:
      "An HTTPS-resolved tarball has no integrity hash in the lockfile, so a changed tarball would not be detected at install time.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "integrity"],
  },
  "non-registry-source": {
    name: "NonRegistrySource",
    shortDescription: "Package resolves outside the HTTPS registry",
    fullDescription:
      "The lockfile resolved URL is outside the HTTPS registry (plain HTTP, git, file, or another non-registry source), bypassing registry integrity and provenance signals.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain"],
  },
  "lockfile-drift": {
    name: "LockfileDrift",
    shortDescription: "Declared dependency is absent from the lockfile",
    fullDescription:
      "A dependency declared in package.json is absent from package-lock.json, so the installed tree does not match the manifests.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain"],
  },
  "missing-provenance": {
    name: "MissingProvenance",
    shortDescription: "Provenance attestation required but none declared",
    fullDescription:
      "Provenance was required by policy or flag, but no attestation is declared for this package version.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "provenance"],
  },
  "provenance-mismatch": {
    name: "ProvenanceMismatch",
    shortDescription: "Attestation source repository differs from declared repository",
    fullDescription:
      "The provenance attestation names a source repository different from the repository the package declares.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "provenance"],
  },
  "license-denied": {
    name: "LicenseDenied",
    shortDescription: "Declared license fails the license policy",
    fullDescription:
      "The declared license expression fails the configured policy: a denied id, an allow-list miss, or denied copyleft terms.",
    defaultLevel: "error",
    tags: ["license-compliance", "supply-chain"],
  },
  "license-unknown": {
    name: "LicenseUnknown",
    shortDescription: "Declared license could not be recognized",
    fullDescription:
      "The license id is not recognized, the expression is outside the supported SPDX subset, or no license is declared under a policy. A human should read the license text.",
    defaultLevel: "warning",
    tags: ["license-compliance", "supply-chain"],
  },
  "license-copyleft": {
    name: "LicenseCopyleft",
    shortDescription: "Copyleft license terms apply",
    fullDescription:
      "Copyleft terms apply on every choosable branch of the declared license expression and the policy warns on copyleft.",
    defaultLevel: "note",
    tags: ["license-compliance", "supply-chain"],
  },
  "known-vulnerability": {
    name: "KnownVulnerability",
    shortDescription: "Locked version is inside a supplied OSV advisory range",
    fullDescription:
      "The locked version falls inside a caller-supplied OSV advisory range. Matching is offline and only as complete as the records supplied; upgrade to the fixed version named in the result.",
    defaultLevel: "error",
    tags: ["security", "vulnerability", "osv"],
  },
  "attestation-malformed": {
    name: "AttestationMalformed",
    shortDescription: "Supplied attestation is not well-formed DSSE/in-toto",
    fullDescription:
      "The supplied attestation envelope or statement is not well-formed DSSE/in-toto, so it cannot be verified.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "attestation"],
  },
  "attestation-signature-invalid": {
    name: "AttestationSignatureInvalid",
    shortDescription: "No attestation signature verifies against the pinned key",
    fullDescription:
      "No DSSE signature verifies against the caller-pinned key over the recomputed PAE, or no trust anchor was supplied.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "attestation"],
  },
  "attestation-subject-mismatch": {
    name: "AttestationSubjectMismatch",
    shortDescription: "Attestation subject does not match the locked package",
    fullDescription:
      "The in-toto subject does not name the locked package, or its digest differs from the lockfile integrity hash.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "attestation"],
  },
  "attestation-predicate-unsupported": {
    name: "AttestationPredicateUnsupported",
    shortDescription: "Attestation predicateType is not on the allowlist",
    fullDescription:
      "The attestation predicateType is not on the allowlist (SLSA provenance, npm publish), so the statement is not accepted as provenance evidence.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "attestation"],
  },
  "attestation-identity-mismatch": {
    name: "AttestationIdentityMismatch",
    shortDescription: "Attestation certificate identity is not the expected identity",
    fullDescription:
      "The bundle certificate SAN is not the expected publisher identity.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "attestation"],
  },
  "dependency-confusion": {
    name: "DependencyConfusion",
    shortDescription: "Private package resolves from a public registry",
    fullDescription:
      "A package under a declared-private scope or name resolves from a public registry host, or .npmrc pins a private scope to a public registry: the dependency-confusion shape.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "dependency-confusion"],
  },
  "private-registry-unpinned": {
    name: "PrivateRegistryUnpinned",
    shortDescription: "Private scope is not pinned to a private registry",
    fullDescription:
      "A private scope has no .npmrc registry mapping while the default registry is public, so a higher public version would shadow the internal package.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "dependency-confusion"],
  },
  "private-registry-mismatch": {
    name: "PrivateRegistryMismatch",
    shortDescription: "Private package resolves from an unexpected host",
    fullDescription:
      "A private package resolves from a host that is neither public nor an expected private registry, has no resolved URL, or its scope is pinned to an unexpected host.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "dependency-confusion"],
  },
  "bundled-binary": {
    name: "BundledBinary",
    shortDescription: "Tarball ships a prebuilt binary artifact",
    fullDescription:
      "A caller-supplied tarball inventory lists a native executable, shared library, Node addon, or WebAssembly module (BUNDLED_BINARY), detected by extension or declared magic bytes. Opaque binaries bypass source review; magic bytes behind a non-binary name gate high as a disguised binary.",
    defaultLevel: "warning",
    tags: ["security", "supply-chain", "binary-transparency"],
  },
  "binary-without-source": {
    name: "BinaryWithoutSource",
    shortDescription: "Prebuilt binaries ship with no corresponding native source",
    fullDescription:
      "The tarball inventory contains prebuilt binaries but no native source (.c/.cc/.cpp/.h/.rs/.go or binding.gyp), so nothing in the package shows what the binaries were built from.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "binary-transparency"],
  },
  "binary-download": {
    name: "BinaryDownload",
    shortDescription: "Install script downloads code from an external URL",
    fullDescription:
      "An install-lifecycle script references an external download URL (BINARY_DOWNLOAD). Downloaded bytes were never in the tarball and are outside the lockfile integrity hash; plain HTTP or no named checksum verification gates high.",
    defaultLevel: "error",
    tags: ["security", "supply-chain", "install-script"],
  },
  "binary-exempted": {
    name: "BinaryExempted",
    shortDescription: "Bundled binary covered by a named, unexpired exemption",
    fullDescription:
      "A bundled binary is covered by a per-file exemption naming its justification, author, and expiry. Recorded at info level so the waiver stays visible; an expired exemption suppresses nothing.",
    defaultLevel: "none",
    tags: ["security", "supply-chain", "binary-transparency"],
  },
};

export interface SarifRule {
  id: RuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  helpUri: string;
  defaultConfiguration: { level: SarifLevel; enabled: true };
  properties: { tags: string[] };
}

export interface SarifResult {
  ruleId: RuleId;
  ruleIndex: number;
  kind: "fail";
  level: SarifLevel;
  message: { text: string };
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: 1; snippet: { text: string } };
    };
    logicalLocations: { name: string; fullyQualifiedName: string; kind: "package" }[];
  }[];
  partialFingerprints: Record<string, string>;
  baselineState?: "new" | "unchanged";
  properties: {
    packageName: string;
    version?: string;
    severity: Severity;
    evidence: string;
    locationKind: "lockfile-record";
    lockPath?: string;
    direct?: boolean;
    orphan?: boolean;
    dependencyPath?: DependencyPathExplanation;
  };
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA;
  version: typeof SARIF_VERSION;
  runs: {
    tool: {
      driver: {
        name: "npm-supply-chain-scan";
        informationUri: string;
        semanticVersion?: string;
        rules: SarifRule[];
      };
    };
    invocations: { executionSuccessful: true }[];
    columnKind: "utf16CodeUnits";
    results: SarifResult[];
    properties: {
      packagesScanned: number;
      counts: Record<Severity, number>;
    };
  }[];
}

export interface SarifOptions {
  /**
   * Repository-relative URI of the scanned lockfile, used as every
   * result's artifact location. Default "package-lock.json". Must be
   * relative (no scheme, no leading slash, no ".." segment): code
   * scanning maps it onto the repository tree.
   */
  lockfileUri?: string;
  /** Tool version stamped as the driver semanticVersion, when known. */
  toolVersion?: string;
  /**
   * Baseline fingerprints (from a baseline file). When supplied, each
   * result is marked baselineState "unchanged" if its fingerprint is
   * in the set and "new" otherwise, mirroring baseline diff gating.
   */
  baselineFingerprints?: Iterable<string>;
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

function validateLockfileUri(uri: string): string {
  if (uri.length === 0) fail("lockfileUri must not be empty");
  if (uri.startsWith("/") || uri.includes("\\") || /^[a-z][a-z0-9+.-]*:/i.test(uri)) {
    fail(`lockfileUri must be a repository-relative path, got ${JSON.stringify(uri)}`);
  }
  if (uri.split("/").includes("..")) {
    fail(`lockfileUri must not contain ".." segments, got ${JSON.stringify(uri)}`);
  }
  return uri;
}

function ruleFor(ruleId: RuleId): SarifRule {
  const meta = RULE_CATALOG[ruleId];
  if (meta === undefined) {
    fail(`unknown ruleId ${JSON.stringify(ruleId)}; refusing to emit SARIF for an uncatalogued rule`);
  }
  return {
    id: ruleId,
    name: meta.name,
    shortDescription: { text: meta.shortDescription },
    fullDescription: { text: meta.fullDescription },
    help: { text: meta.fullDescription },
    helpUri: "https://github.com/ToniAdreal/npm-supply-chain-scan#rules",
    defaultConfiguration: { level: meta.defaultLevel, enabled: true },
    properties: { tags: [...meta.tags] },
  };
}

function resultFor(
  finding: Finding,
  ruleIndex: number,
  lockfileUri: string,
  baseline: ReadonlySet<string> | undefined,
): SarifResult {
  if (finding.packageName.length === 0) fail("finding packageName must not be empty");
  if (finding.message.length === 0) fail(`finding ${finding.ruleId} message must not be empty`);
  if (finding.evidence.length === 0) fail(`finding ${finding.ruleId} evidence must not be empty`);
  const fingerprint = fingerprintFinding(finding);
  const where = finding.version ? `${finding.packageName}@${finding.version}` : finding.packageName;
  const path = finding.dependencyPath;
  const messageParts = [finding.message, `Evidence: ${finding.evidence}`];
  if (path !== undefined) {
    // Orphans are named as orphans in the message itself, not given an
    // invented introduction path (formatDependencyPath already does
    // this; keep it verbatim so SARIF and human reports agree).
    messageParts.push(formatDependencyPath(path));
  }
  const properties: SarifResult["properties"] = {
    packageName: finding.packageName,
    severity: finding.severity,
    evidence: finding.evidence,
    locationKind: "lockfile-record",
  };
  if (finding.version !== undefined) properties.version = finding.version;
  if (path !== undefined) {
    properties.lockPath = path.lockPath;
    properties.direct = path.direct;
    properties.orphan = path.orphan;
    properties.dependencyPath = path;
  }
  const result: SarifResult = {
    ruleId: finding.ruleId,
    ruleIndex,
    kind: "fail",
    level: sarifLevelForSeverity(finding.severity),
    message: { text: messageParts.join(" ") },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: lockfileUri },
          region: {
            startLine: 1,
            snippet: { text: path?.lockPath ?? where },
          },
        },
        logicalLocations: [
          { name: finding.packageName, fullyQualifiedName: where, kind: "package" },
        ],
      },
    ],
    partialFingerprints: { [SARIF_FINGERPRINT_KEY]: fingerprint },
    properties,
  };
  if (baseline !== undefined) {
    result.baselineState = baseline.has(fingerprint) ? "unchanged" : "new";
  }
  return result;
}

/**
 * Build a SARIF 2.1.0 log from a scan report. Only rules that fired
 * are listed in the driver, sorted by id; results keep report order.
 * An empty report yields a valid log with empty rules and results, so
 * uploading it clears previously reported alerts for this tool.
 */
export function buildSarif(report: ScanReport, options: SarifOptions = {}): SarifLog {
  const lockfileUri = validateLockfileUri(options.lockfileUri ?? "package-lock.json");
  if (options.toolVersion !== undefined && options.toolVersion.length === 0) {
    fail("toolVersion must not be empty when supplied");
  }
  const baseline =
    options.baselineFingerprints === undefined
      ? undefined
      : new Set(options.baselineFingerprints);
  const firedRuleIds = [...new Set(report.findings.map((f) => f.ruleId))].sort((a, b) =>
    a.localeCompare(b),
  );
  const rules = firedRuleIds.map(ruleFor);
  const ruleIndexById = new Map(firedRuleIds.map((id, i) => [id, i]));
  const results = report.findings.map((finding) =>
    resultFor(finding, ruleIndexById.get(finding.ruleId) ?? 0, lockfileUri, baseline),
  );
  const driver: SarifLog["runs"][number]["tool"]["driver"] = {
    name: "npm-supply-chain-scan",
    informationUri: "https://github.com/ToniAdreal/npm-supply-chain-scan",
    rules,
  };
  if (options.toolVersion !== undefined) driver.semanticVersion = options.toolVersion;
  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: { driver },
        invocations: [{ executionSuccessful: true }],
        columnKind: "utf16CodeUnits",
        results,
        properties: {
          packagesScanned: report.packagesScanned,
          counts: { ...report.counts },
        },
      },
    ],
  };
}

/** Render a scan report as deterministic SARIF 2.1.0 JSON (2-space indent). */
export function renderSarif(report: ScanReport, options: SarifOptions = {}): string {
  return JSON.stringify(buildSarif(report, options), null, 2);
}
