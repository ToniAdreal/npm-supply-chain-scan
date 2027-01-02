import { POPULAR_PACKAGES, POPULAR_SCOPED_PACKAGES } from "./popular.js";
import { matchAdvisories, parseOsvAdvisories } from "./osv.js";
import {
  verifyAttestation,
  type AttestationInput,
  type AttestationVerdict,
} from "./attestation.js";
import {
  evaluateLicense,
  normalizeRepositoryRef,
  parseLicensePolicy,
  type LicensePolicy,
} from "./policy.js";
import {
  explainDependencyPaths,
  explanationForPackage,
  formatDependencyPath,
  remediationFor,
  type DependencyPathExplanation,
} from "./paths.js";
import {
  checkPrebuiltBinaries,
  parseTarballInventories,
} from "./binaries.js";
import {
  checkDependencyConfusion,
  parseNpmrc,
  type DependencyConfusionPolicy,
} from "./confusion.js";

export type Severity = "high" | "medium" | "low" | "info";

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
};

export type RuleId =
  | "install-script"
  | "typosquat"
  | "missing-repository"
  | "new-package"
  | "single-maintainer"
  | "missing-integrity"
  | "non-registry-source"
  | "lockfile-drift"
  | "missing-provenance"
  | "provenance-mismatch"
  | "license-denied"
  | "license-unknown"
  | "license-copyleft"
  | "known-vulnerability"
  | "attestation-malformed"
  | "attestation-signature-invalid"
  | "attestation-subject-mismatch"
  | "attestation-predicate-unsupported"
  | "attestation-identity-mismatch"
  | "dependency-confusion"
  | "private-registry-unpinned"
  | "private-registry-mismatch"
  | "bundled-binary"
  | "binary-without-source"
  | "binary-download"
  | "binary-exempted";

export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  packageName: string;
  version?: string;
  /** The concrete input that triggered the rule, quoted so a human can re-check it. */
  evidence: string;
  message: string;
  /**
   * Shortest introduction path from the root, direct/transitive/orphan
   * classification, and named remediation (see paths.ts). Present on
   * package-level findings when a lockfile was scanned; absent for
   * lockfile-drift, whose package is by definition not in the graph.
   * Deliberately not part of the baseline fingerprint: a path change
   * alone must not re-flag an accepted finding as new.
   */
  dependencyPath?: DependencyPathExplanation;
}

export interface LockEntry {
  name: string;
  version?: string;
  resolved?: string;
  integrity?: string;
  hasInstallScript: boolean;
  dev: boolean;
}

export interface ProvenanceMetadata {
  /** Whether the registry declares a provenance attestation for this version. */
  attested: boolean;
  /** Publisher identity as declared by the registry, when known. */
  publisher?: string;
  /** Source repository named by the attestation, when known. */
  sourceRepository?: string;
}

export interface RegistryMetadata {
  /** Repository URL/string as declared by the package; null means explicitly none. */
  repository?: string | null;
  maintainers?: readonly string[] | number;
  /** ISO timestamp the package (or this version) was first published. */
  publishedAt?: string;
  scripts?: Record<string, string>;
  /** Declared license expression (SPDX subset); null means explicitly none. */
  license?: string | null;
  /** Provenance attestation signal; null means explicitly none declared. */
  provenance?: ProvenanceMetadata | null;
}

export interface ScanOptions {
  /** Reference time for age checks. Defaults to the current time. */
  now?: Date;
  /** Max Damerau-Levenshtein distance that still counts as a typosquat. Default 2. */
  typosquatMaxDistance?: number;
  /** Packages published fewer than this many days ago are flagged. Default 30. */
  newPackageDays?: number;
  popularPackages?: readonly string[];
  popularScopedPackages?: readonly string[];
  /**
   * License policy gate. When set, every package with a metadata source
   * (installed package.json or registry metadata) is evaluated against
   * it; malformed policies throw instead of silently disabling the gate.
   */
  licensePolicy?: LicensePolicy;
  /**
   * Flag packages with no declared provenance attestation. Defaults to
   * the license policy's `requireProvenance`, then false.
   */
  requireProvenance?: boolean;
  /**
   * Dependency-confusion gate: names/scopes declared private must not
   * resolve from a public registry, and (when `npmrc` is supplied)
   * their scope must be pinned to a private registry. Malformed
   * policies throw instead of silently disabling the gate.
   */
  dependencyConfusion?: DependencyConfusionPolicy;
}

export interface ScanInput {
  /** Parsed package.json of the project under scan. */
  packageJson?: unknown;
  /** Parsed package-lock.json (lockfileVersion 1, 2, or 3). */
  lockfile?: unknown;
  /** package.json objects read from node_modules, keyed by package name. */
  installedPackages?: Record<string, unknown>;
  /** Offline registry metadata fixtures, keyed by package name. */
  metadata?: Record<string, RegistryMetadata>;
  /**
   * Caller-supplied OSV advisories (record, array, or `{ vulns: [...] }`).
   * Matching is offline and only as complete as the records supplied.
   */
  advisories?: unknown;
  /**
   * Caller-supplied DSSE/Sigstore attestations keyed by package name,
   * verified offline against the lockfile integrity (see attestation.ts).
   * A verified attestation satisfies `requireProvenance`; a supplied but
   * invalid one yields its named attestation finding instead of
   * `missing-provenance`. Keys naming packages absent from the lockfile
   * fail closed: a typo must not scan ungated.
   */
  attestations?: Record<string, AttestationInput>;
  /**
   * Raw `.npmrc` text for the dependency-confusion pinning checks.
   * Only registry lines are parsed; auth tokens are never read into
   * findings. Ignored unless `options.dependencyConfusion` is set.
   */
  npmrc?: string;
  /**
   * Caller-supplied tarball inventories (file lists with optional magic
   * bytes, install-script text, attestation state, and per-file binary
   * exemptions), judged for prebuilt binaries and install-time binary
   * downloads (see binaries.ts). Inventories naming packages absent
   * from the lockfile, or a version other than the locked one, fail
   * closed: a stale inventory must not scan ungated.
   */
  tarballInventories?: unknown;
  options?: ScanOptions;
}

export interface ScanReport {
  findings: Finding[];
  packagesScanned: number;
  counts: Record<Severity, number>;
}

const INSTALL_SCRIPT_NAMES = ["preinstall", "install", "postinstall"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/** Damerau-Levenshtein distance (adjacent transposition costs 1). */
export function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const d: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let best = Math.min(
        (d[i - 1]?.[j] ?? 0) + 1,
        (d[i]?.[j - 1] ?? 0) + 1,
        (d[i - 1]?.[j - 1] ?? 0) + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, (d[i - 2]?.[j - 2] ?? 0) + 1);
      }
      const row = d[i];
      if (row) row[j] = best;
    }
  }
  return d[m]?.[n] ?? 0;
}

export interface TyposquatMatch {
  target: string;
  distance: number;
}

/**
 * Decide whether `name` looks like a typosquat of a popular package.
 * Guards against false positives:
 * - exact matches are never flagged;
 * - names shorter than 4 characters are never flagged (edit distance is
 *   meaningless at that length);
 * - a popular name followed by a `-` suffix (lodash-es, react-dom) is a
 *   legitimate variant pattern, not a typosquat;
 * - scoped names are only compared against scoped popular names, so a
 *   legitimate @types/node is never compared with an unscoped "node";
 * - candidate and target must share their first character (for scoped
 *   names, the scope must match): typosquats preserve the first letter a
 *   typist aimed at, while unrelated short names ("fine" vs "vite",
 *   distance 2) must not false-positive.
 */
export function typosquatMatch(
  name: string,
  options: ScanOptions = {},
): TyposquatMatch | null {
  const maxDistance = options.typosquatMaxDistance ?? 2;
  const scoped = name.startsWith("@");
  const targets = scoped
    ? (options.popularScopedPackages ?? POPULAR_SCOPED_PACKAGES)
    : (options.popularPackages ?? POPULAR_PACKAGES);
  if (targets.includes(name)) return null;
  if (name.length < 4) return null;
  let best: TyposquatMatch | null = null;
  for (const target of targets) {
    if (target.length < 4) continue;
    if (scoped) {
      // Scope must match exactly; only the package part may be a near-miss.
      if (name.split("/")[0] !== target.split("/")[0]) continue;
    } else if (name[0] !== target[0]) {
      continue;
    }
    if (!scoped && name.startsWith(`${target}-`)) continue;
    const distance = editDistance(name, target);
    if (distance >= 1 && distance <= maxDistance && distance < target.length) {
      if (best === null || distance < best.distance) {
        best = { target, distance };
      }
    }
  }
  return best;
}

function lockEntryFrom(name: string, raw: Record<string, unknown>): LockEntry {
  const entry: LockEntry = {
    name,
    hasInstallScript: raw["hasInstallScript"] === true,
    dev: raw["dev"] === true,
  };
  const version = asString(raw["version"]);
  if (version) entry.version = version;
  const resolved = asString(raw["resolved"]);
  if (resolved) entry.resolved = resolved;
  const integrity = asString(raw["integrity"]);
  if (integrity) entry.integrity = integrity;
  return entry;
}

/** Parse a package-lock.json object (v1 `dependencies` tree or v2/v3 `packages` map). */
export function parseLockfile(lockfile: unknown): LockEntry[] {
  if (!isRecord(lockfile)) fail("package-lock.json must be a JSON object");
  const entries: LockEntry[] = [];
  const packages = lockfile["packages"];
  if (isRecord(packages)) {
    for (const [path, raw] of Object.entries(packages)) {
      if (path === "" || !isRecord(raw)) continue;
      const marker = "node_modules/";
      const idx = path.lastIndexOf(marker);
      if (idx === -1) continue;
      const name = path.slice(idx + marker.length);
      if (name.length > 0) entries.push(lockEntryFrom(name, raw));
    }
    return entries;
  }
  const dependencies = lockfile["dependencies"];
  if (isRecord(dependencies)) {
    const walk = (deps: Record<string, unknown>): void => {
      for (const [name, raw] of Object.entries(deps)) {
        if (!isRecord(raw)) continue;
        entries.push(lockEntryFrom(name, raw));
        const nested = raw["dependencies"];
        if (isRecord(nested)) walk(nested);
      }
    };
    walk(dependencies);
    return entries;
  }
  fail("package-lock.json has neither a `packages` map nor a `dependencies` tree");
}

/** Direct dependency names declared in a package.json object. */
export function directDependencyNames(packageJson: unknown): string[] {
  if (!isRecord(packageJson)) fail("package.json must be a JSON object");
  const names = new Set<string>();
  for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
    const deps = packageJson[field];
    if (isRecord(deps)) {
      for (const name of Object.keys(deps)) names.add(name);
    }
  }
  return [...names].sort();
}

function installScriptsIn(scripts: unknown): string[] {
  if (!isRecord(scripts)) return [];
  return INSTALL_SCRIPT_NAMES.filter((s) => asString(scripts[s]) !== undefined);
}

function repositoryOf(pkg: Record<string, unknown>): string | undefined {
  const repo = pkg["repository"];
  if (typeof repo === "string" && repo.length > 0) return repo;
  if (isRecord(repo)) return asString(repo["url"]);
  return undefined;
}

/** Declared license expression from an installed package.json, if any. */
export function declaredLicenseOf(pkg: Record<string, unknown>): string | undefined {
  const license = pkg["license"];
  if (typeof license === "string" && license.length > 0) return license;
  if (isRecord(license)) return asString(license["type"]);
  const licenses = pkg["licenses"];
  if (Array.isArray(licenses)) {
    const ids = licenses
      .map((item) => (typeof item === "string" ? item : isRecord(item) ? asString(item["type"]) : undefined))
      .filter((id): id is string => id !== undefined);
    if (ids.length === 1) return ids[0];
    if (ids.length > 1) return `(${ids.join(" OR ")})`;
  }
  return undefined;
}

function maintainerCount(meta: RegistryMetadata): number | undefined {
  if (typeof meta.maintainers === "number") return meta.maintainers;
  if (Array.isArray(meta.maintainers)) return meta.maintainers.length;
  return undefined;
}

function finding(
  ruleId: RuleId,
  severity: Severity,
  entry: LockEntry,
  evidence: string,
  message: string,
): Finding {
  const f: Finding = { ruleId, severity, packageName: entry.name, evidence, message };
  if (entry.version) f.version = entry.version;
  return f;
}

/** Scan one project's manifests. Pure: no filesystem or network access. */
export function scanProject(input: ScanInput): ScanReport {
  const options = input.options ?? {};
  // A malformed policy fails closed here too, not only in the CLI file
  // loader: silently ignoring a typo'd gate would report a clean scan.
  const licensePolicy = options.licensePolicy === undefined
    ? undefined
    : parseLicensePolicy(options.licensePolicy);
  const requireProvenance = options.requireProvenance ?? licensePolicy?.requireProvenance ?? false;
  const now = options.now ?? new Date();
  const newPackageDays = options.newPackageDays ?? 30;
  // Validate manifest shapes up front: malformed input fails closed with a
  // named error instead of silently scanning nothing.
  const declaredNames = input.packageJson === undefined ? [] : directDependencyNames(input.packageJson);
  const entries = input.lockfile === undefined ? [] : parseLockfile(input.lockfile);
  const byName = new Map<string, LockEntry>();
  for (const entry of entries) {
    // Nested duplicates: keep the first (shallowest) entry per name for rule
    // purposes, but still count every lock entry as scanned below.
    if (!byName.has(entry.name)) byName.set(entry.name, entry);
  }
  const findings: Finding[] = [];
  const fixedVersionByFinding = new Map<Finding, string>();
  const attestationVerdicts = new Map<string, AttestationVerdict>();
  if (input.attestations !== undefined) {
    for (const [name, attestation] of Object.entries(input.attestations)) {
      const entry = byName.get(name);
      if (entry === undefined) {
        fail(`attestation supplied for "${name}", which is not in the lockfile`);
      }
      const keys = [
        ...(attestation.publicKeysPem ?? []),
        ...(attestation.publicKeyPem !== undefined ? [attestation.publicKeyPem] : []),
      ];
      attestationVerdicts.set(name, verifyAttestation(attestation.bundle ?? attestation.envelope, {
        publicKeysPem: keys,
        expectedPackage: entry.version ? { name: entry.name, version: entry.version } : { name: entry.name },
        ...(entry.integrity !== undefined ? { expectedIntegrity: entry.integrity } : {}),
        ...(attestation.allowedPredicateTypes !== undefined
          ? { allowedPredicateTypes: attestation.allowedPredicateTypes }
          : {}),
        ...(attestation.expectedIdentity !== undefined
          ? { expectedIdentity: attestation.expectedIdentity }
          : {}),
        ...(attestation.allowBundleCertificate !== undefined
          ? { allowBundleCertificate: attestation.allowBundleCertificate }
          : {}),
      }));
    }
  }

  for (const entry of byName.values()) {
    const meta = input.metadata?.[entry.name];
    const installed = input.installedPackages?.[entry.name];
    const installedPkg = isRecord(installed) ? installed : undefined;

    // Rule: install scripts run arbitrary code at `npm install` time.
    const scriptNames = new Set<string>();
    if (entry.hasInstallScript) scriptNames.add("(lockfile hasInstallScript)");
    for (const s of installScriptsIn(installedPkg?.["scripts"])) scriptNames.add(s);
    for (const s of installScriptsIn(meta?.scripts)) scriptNames.add(s);
    if (scriptNames.size > 0) {
      findings.push(finding(
        "install-script", "medium", entry,
        `scripts: ${[...scriptNames].sort().join(", ")}`,
        `${entry.name} runs code during install; review the script before trusting this dependency.`,
      ));
    }

    // Rule: typosquat of a popular package.
    const typo = typosquatMatch(entry.name, options);
    if (typo) {
      findings.push(finding(
        "typosquat", "high", entry,
        `edit distance ${typo.distance} from popular package "${typo.target}"`,
        `${entry.name} looks like a typosquat of ${typo.target}; verify this is the package you meant to install.`,
      ));
    }

    // Rule: missing repository field (only when we have a source that
    // would declare it: registry metadata or the installed package.json).
    const repo = installedPkg ? repositoryOf(installedPkg) : meta?.repository ?? undefined;
    const repoKnown = installedPkg !== undefined || meta !== undefined;
    if (repoKnown && !repo) {
      findings.push(finding(
        "missing-repository", "low", entry,
        "no repository field in package metadata",
        `${entry.name} declares no source repository, so its code cannot be audited upstream.`,
      ));
    }

    // Rule: brand-new package (classic typosquat / account-takeover shape).
    if (meta?.publishedAt) {
      const published = new Date(meta.publishedAt);
      if (!Number.isNaN(published.getTime())) {
        const ageDays = (now.getTime() - published.getTime()) / 86_400_000;
        if (ageDays >= 0 && ageDays < newPackageDays) {
          findings.push(finding(
            "new-package", "medium", entry,
            `published ${meta.publishedAt} (${Math.floor(ageDays)}d before scan)`,
            `${entry.name} was published less than ${newPackageDays} days ago; new packages have no track record yet.`,
          ));
        }
      }
    }

    // Rule: a single maintainer is a single point of compromise.
    if (meta) {
      const count = maintainerCount(meta);
      if (count === 1) {
        findings.push(finding(
          "single-maintainer", "low", entry,
          "maintainers: 1",
          `${entry.name} has exactly one maintainer; one compromised account compromises the package.`,
        ));
      }
    }

    // Rule: registry tarball without an integrity hash cannot be verified.
    if (entry.resolved && entry.resolved.startsWith("https://") && !entry.integrity) {
      findings.push(finding(
        "missing-integrity", "medium", entry,
        `resolved: ${entry.resolved} (no integrity field)`,
        `${entry.name} resolves over HTTPS but the lockfile records no integrity hash to verify the tarball.`,
      ));
    }

    // Rule: non-registry sources bypass registry immutability guarantees.
    if (entry.resolved && !entry.resolved.startsWith("https://")) {
      const plainHttp = entry.resolved.startsWith("http://");
      findings.push(finding(
        "non-registry-source", plainHttp ? "high" : "medium", entry,
        `resolved: ${entry.resolved}`,
        plainHttp
          ? `${entry.name} resolves over plain HTTP; the tarball can be modified in transit.`
          : `${entry.name} resolves from a non-registry source (${entry.resolved.split(":")[0]}:), outside registry immutability.`,
      ));
    }
    // Rule: supplied DSSE attestation, verified offline (attestation.ts).
    // A verified bundle satisfies requireProvenance even with no registry
    // metadata; an invalid one reports its named failure(s) at high
    // severity and supersedes missing-provenance for this package.
    const verdict = attestationVerdicts.get(entry.name);
    if (verdict !== undefined && !verdict.ok) {
      for (const [i, code] of verdict.failures.entries()) {
        findings.push(finding(
          code, "high", entry,
          verdict.reasons[i] ?? code,
          `${entry.name} carries a supplied attestation that does not verify (${code}); do not trust this tarball's provenance.`,
        ));
      }
    }

    // Rule: provenance attestation signal. This checks declared metadata
    // (attestation present, source repository consistent with the declared
    // repository); bundle verification is the attestation rule above.
    const provenance = meta?.provenance ?? undefined;
    if (
      requireProvenance &&
      provenance?.attested !== true &&
      verdict?.ok !== true &&
      verdict === undefined
    ) {
      findings.push(finding(
        "missing-provenance", "medium", entry,
        meta === undefined
          ? "no registry metadata, so no provenance attestation is declared"
          : "registry metadata declares no provenance attestation",
        `${entry.name} has no provenance attestation tying the tarball to a source repository and build.`,
      ));
    }
    if (provenance?.attested && provenance.sourceRepository && repo) {
      const attestedRepo = normalizeRepositoryRef(provenance.sourceRepository);
      const declaredRepo = normalizeRepositoryRef(repo);
      if (declaredRepo !== undefined && attestedRepo !== declaredRepo) {
        findings.push(finding(
          "provenance-mismatch", "high", entry,
          `attestation source: ${provenance.sourceRepository}; declared repository: ${repo}` +
            (provenance.publisher ? `; publisher: ${provenance.publisher}` : ""),
          `${entry.name} was attested from a different repository than the one it declares; verify which source actually built this tarball.`,
        ));
      }
    }

    // Rule: license policy gate (opt-in via options.licensePolicy).
    if (licensePolicy !== undefined && (installedPkg !== undefined || meta !== undefined)) {
      const expression = (installedPkg ? declaredLicenseOf(installedPkg) : undefined) ??
        (typeof meta?.license === "string" && meta.license.length > 0 ? meta.license : undefined);
      if (expression === undefined) {
        findings.push(finding(
          "license-unknown", licensePolicy.unknown === "deny" ? "high" : "medium", entry,
          "no license declared in package metadata",
          `${entry.name} declares no license, so the license policy cannot pass it.`,
        ));
      } else {
        const verdict = evaluateLicense(expression, licensePolicy);
        if (verdict.status === "denied") {
          findings.push(finding(
            "license-denied", "high", entry,
            `license: ${expression} — ${verdict.reasons.join("; ")}`,
            `${entry.name} is licensed under terms the policy rejects (${expression}).`,
          ));
        } else if (verdict.status === "unknown") {
          findings.push(finding(
            "license-unknown", licensePolicy.unknown === "deny" ? "high" : "medium", entry,
            `license: ${expression} — ${verdict.reasons.join("; ")}`,
            `${entry.name} declares a license the policy cannot recognize (${expression}); a human should read it.`,
          ));
        } else {
          const copyleft = verdict.unavoidableCopyleft.filter(
            (id) => !(licensePolicy.allow ?? []).includes(id),
          );
          if (copyleft.length > 0 && (licensePolicy.copyleft ?? "warn") === "warn") {
            findings.push(finding(
              "license-copyleft", "low", entry,
              `license: ${expression} (copyleft: ${copyleft.join(", ")})`,
              `${entry.name} carries copyleft terms (${copyleft.join(", ")}); confirm they fit how this project is distributed.`,
            ));
          }
        }
      }
    }
  }

  // Rule: locked version falls inside a supplied OSV advisory range.
  if (input.advisories !== undefined) {
    const advisories = parseOsvAdvisories(input.advisories);
    const unique = [...new Map(entries.map((e) => [`${e.name}@${e.version ?? ""}`, e])).values()];
    for (const match of matchAdvisories(unique, advisories)) {
      const aliasText = match.aliases.length > 0 ? ` (${match.aliases.join(", ")})` : "";
      const fixText = match.fixedVersion ? `; fixed in ${match.fixedVersion}` : "; no fixed version declared";
      const vulnFinding: Finding = {
        ruleId: "known-vulnerability",
        severity: match.severity,
        packageName: match.packageName,
        version: match.version,
        evidence: `${match.advisoryId}${aliasText} affects ${match.affectedSpan}${fixText}` +
          (match.referenceUrl ? `; ${match.referenceUrl}` : ""),
        message: `${match.packageName}@${match.version} is affected by ${match.advisoryId}` +
          (match.summary ? `: ${match.summary}` : "") +
          (match.fixedVersion ? ` Upgrade to ${match.fixedVersion} or later.` : " No fixed version is declared in the advisory."),
      };
      if (match.fixedVersion) fixedVersionByFinding.set(vulnFinding, match.fixedVersion);
      findings.push(vulnFinding);
    }
  }

  // Rule: dependency confusion — declared-private names/scopes resolving
  // from a public registry, or unpinned in .npmrc (see confusion.ts).
  // Every lock entry is checked, not just the shallowest per name: a
  // nested public copy of an internal package is still internal code
  // replaced. Identical findings from duplicate entries collapse.
  if (options.dependencyConfusion !== undefined) {
    const npmrc = input.npmrc === undefined ? undefined : parseNpmrc(input.npmrc);
    const seen = new Set<string>();
    for (const f of checkDependencyConfusion(entries, options.dependencyConfusion, npmrc)) {
      const key = `${f.ruleId}|${f.packageName}|${f.version ?? ""}|${f.evidence}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(f);
    }
  }

  // Rule: prebuilt binaries / install-time binary downloads in supplied
  // tarball inventories (binaries.ts). Exemptions and the attestation
  // downgrade are judged inside checkPrebuiltBinaries, in that order;
  // VEX never suppresses these findings (it judges advisory matches).
  if (input.tarballInventories !== undefined) {
    const parsed = parseTarballInventories(input.tarballInventories);
    if (input.lockfile !== undefined) {
      for (const inventory of parsed.inventories) {
        const entry = byName.get(inventory.packageName);
        if (entry === undefined) {
          fail(`tarball inventory supplied for "${inventory.packageName}", which is not in the lockfile`);
        }
        if (
          inventory.version !== undefined &&
          entry.version !== undefined &&
          inventory.version !== entry.version
        ) {
          fail(
            `tarball inventory for "${inventory.packageName}" is version ${inventory.version}, ` +
              `but the lockfile locks ${entry.version}; a stale inventory must not scan ungated`,
          );
        }
      }
    }
    for (const f of checkPrebuiltBinaries(parsed, { now })) findings.push(f);
  }

  // Rule: package.json declares a dependency the lockfile does not contain.
  if (input.packageJson !== undefined && input.lockfile !== undefined) {
    for (const name of declaredNames) {
      if (!byName.has(name)) {
        findings.push({
          ruleId: "lockfile-drift",
          severity: "medium",
          packageName: name,
          evidence: "declared in package.json, absent from package-lock.json",
          message: `${name} is declared but not locked; the installed tree does not match the manifests.`,
        });
      }
    }
  }

  // Attach dependency-path explanations (paths.ts): every package-level
  // finding names how the package was introduced and what to upgrade.
  // lockfile-drift is excluded — its package is absent from the graph.
  if (input.lockfile !== undefined) {
    const explanations = explainDependencyPaths(input.lockfile, input.packageJson);
    for (const f of findings) {
      if (f.ruleId === "lockfile-drift") continue;
      const explanation = explanationForPackage(explanations, f.packageName, f.version);
      if (explanation === undefined) continue;
      f.dependencyPath = {
        ...explanation,
        remediation: remediationFor(explanation, fixedVersionByFinding.get(f)),
      };
    }
  }

  findings.sort((a, b) =>
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
    a.packageName.localeCompare(b.packageName) ||
    a.ruleId.localeCompare(b.ruleId),
  );
  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return { findings, packagesScanned: entries.length, counts };
}

/** Exit code policy: 1 when any finding is at or above `failOn`, else 0. */
export function exitCodeFor(report: ScanReport, failOn: Severity = "high"): number {
  const threshold = SEVERITY_RANK[failOn];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
}

export function renderJsonReport(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderHumanReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`npm-supply-chain-scan: ${report.packagesScanned} locked package(s) scanned`);
  lines.push(
    `findings: ${report.findings.length} (high ${report.counts.high}, medium ${report.counts.medium}, low ${report.counts.low}, info ${report.counts.info})`,
  );
  if (report.findings.length === 0) {
    lines.push("no supply-chain risk signals found");
    return lines.join("\n");
  }
  for (const f of report.findings) {
    const where = f.version ? `${f.packageName}@${f.version}` : f.packageName;
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} ${where} — ${f.evidence}`);
    lines.push(`    ${f.message}`);
    if (f.dependencyPath) lines.push(`    ${formatDependencyPath(f.dependencyPath)}`);
  }
  return lines.join("\n");
}
