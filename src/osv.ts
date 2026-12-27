/**
 * Offline OSV advisory matching.
 *
 * The caller supplies OSV records (https://ossf.github.io/osv-schema/),
 * e.g. exported from OSV.dev / GHSA, and this module decides which locked
 * npm packages fall inside an advisory's affected ranges. It never fetches
 * advisories itself: matching is only as complete as the records supplied,
 * and a clean result means "no supplied advisory matches", not "no known
 * vulnerabilities exist".
 */

export type OsvSeverityLabel = "CRITICAL" | "HIGH" | "MODERATE" | "MEDIUM" | "LOW";

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

export interface OsvAffected {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: { type?: string; events?: OsvRangeEvent[] }[];
  versions?: string[];
  database_specific?: { severity?: string };
}

export interface OsvAdvisory {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  withdrawn?: string;
  severity?: { type?: string; score?: string }[];
  affected?: OsvAffected[];
  references?: { type?: string; url?: string }[];
  database_specific?: { severity?: string };
}

export interface AdvisoryMatch {
  advisoryId: string;
  aliases: string[];
  packageName: string;
  version: string;
  /** Human-readable affected span that matched, e.g. ">=1.0.0 <1.2.3". */
  affectedSpan: string;
  /** First fixed version above the locked one in the matched span, if declared. */
  fixedVersion?: string;
  severity: "high" | "medium" | "low";
  summary?: string;
  referenceUrl?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

/**
 * Parse caller-supplied OSV data: a single record, an array of records, or
 * an OSV API response object with a `vulns` array. Malformed records fail
 * closed: silently dropping a broken advisory would report a clean scan.
 */
export function parseOsvAdvisories(input: unknown): OsvAdvisory[] {
  let list: unknown[];
  if (Array.isArray(input)) list = input;
  else if (isRecord(input) && Array.isArray(input["vulns"])) list = input["vulns"];
  else if (isRecord(input) && typeof input["id"] === "string") list = [input];
  else fail("advisories must be an OSV record, an array of records, or an object with a `vulns` array");
  return list.map((raw, i) => {
    if (!isRecord(raw) || typeof raw["id"] !== "string" || raw["id"].length === 0) {
      fail(`advisory at index ${i} has no string \`id\``);
    }
    if (raw["affected"] !== undefined && !Array.isArray(raw["affected"])) {
      fail(`advisory ${raw["id"]} has a non-array \`affected\` field`);
    }
    return raw as unknown as OsvAdvisory;
  });
}

interface ParsedVersion {
  core: number[];
  prerelease: (string | number)[];
}

/** Parse a semver-ish version ("v1.2.3-beta.1+build"); null when unparseable. */
export function parseVersion(version: string): ParsedVersion | null {
  const cleaned = version.trim().replace(/^v/i, "").split("+")[0] ?? "";
  const [corePart, ...preParts] = cleaned.split("-");
  if (!corePart || !/^\d+(\.\d+)*$/.test(corePart)) return null;
  const core = corePart.split(".").map((n) => Number.parseInt(n, 10));
  while (core.length < 3) core.push(0);
  const prerelease: (string | number)[] = [];
  if (preParts.length > 0) {
    for (const seg of preParts.join("-").split(".")) {
      if (seg.length === 0) return null;
      prerelease.push(/^\d+$/.test(seg) ? Number.parseInt(seg, 10) : seg);
    }
  }
  return { core, prerelease };
}

/** Semver ordering: -1, 0, or 1. Unparseable versions sort before parseable ones. */
export function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (pa === null || pb === null) {
    if (pa === pb) return a === b ? 0 : a < b ? -1 : 1;
    return pa === null ? -1 : 1;
  }
  for (let i = 0; i < Math.max(pa.core.length, pb.core.length); i++) {
    const diff = (pa.core[i] ?? 0) - (pb.core[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  // A release outranks any of its prereleases (1.0.0 > 1.0.0-rc.1).
  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;
  for (let i = 0; i < Math.max(pa.prerelease.length, pb.prerelease.length); i++) {
    const sa = pa.prerelease[i];
    const sb = pb.prerelease[i];
    if (sa === undefined) return -1;
    if (sb === undefined) return 1;
    if (sa === sb) continue;
    if (typeof sa === "number" && typeof sb === "number") return sa < sb ? -1 : 1;
    if (typeof sa === "number") return -1;
    if (typeof sb === "number") return 1;
    return sa < sb ? -1 : 1;
  }
  return 0;
}

interface Span {
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
}

/** Fold an OSV event list into [introduced, fixed|last_affected] spans. */
function spansFromEvents(events: OsvRangeEvent[]): Span[] {
  const spans: Span[] = [];
  let open: Span | null = null;
  for (const event of events) {
    if (typeof event.introduced === "string") {
      if (open) spans.push(open);
      open = event.introduced === "0" ? {} : { introduced: event.introduced };
    } else if (typeof event.fixed === "string") {
      const span = open ?? {};
      span.fixed = event.fixed;
      spans.push(span);
      open = null;
    } else if (typeof event.last_affected === "string") {
      const span = open ?? {};
      span.lastAffected = event.last_affected;
      spans.push(span);
      open = null;
    }
  }
  if (open) spans.push(open);
  return spans;
}

function spanContains(span: Span, version: string): boolean {
  if (span.introduced !== undefined && compareVersions(version, span.introduced) < 0) return false;
  if (span.fixed !== undefined && compareVersions(version, span.fixed) >= 0) return false;
  if (span.lastAffected !== undefined && compareVersions(version, span.lastAffected) > 0) return false;
  return true;
}

function describeSpan(span: Span): string {
  const from = span.introduced !== undefined ? `>=${span.introduced}` : ">=0";
  if (span.fixed !== undefined) return `${from} <${span.fixed}`;
  if (span.lastAffected !== undefined) return `${from} <=${span.lastAffected}`;
  return from;
}

function severityOf(advisory: OsvAdvisory, affected: OsvAffected): AdvisoryMatch["severity"] {
  const label = (affected.database_specific?.severity ?? advisory.database_specific?.severity ?? "")
    .toUpperCase();
  if (label === "CRITICAL" || label === "HIGH") return "high";
  if (label === "MODERATE" || label === "MEDIUM") return "medium";
  if (label === "LOW") return "low";
  // No label: a known-vulnerability hit still gates at high by default.
  return "high";
}

/**
 * Match locked packages against supplied OSV advisories. Withdrawn records
 * and non-npm ecosystems never match. Each advisory matches a package at
 * most once, via the first affected span (or explicit version list) hit.
 */
export function matchAdvisories(
  packages: readonly { name: string; version?: string }[],
  advisories: readonly OsvAdvisory[],
): AdvisoryMatch[] {
  const matches: AdvisoryMatch[] = [];
  for (const advisory of advisories) {
    if (typeof advisory.withdrawn === "string" && advisory.withdrawn.length > 0) continue;
    for (const affected of advisory.affected ?? []) {
      const ecosystem = affected.package?.ecosystem;
      const name = affected.package?.name;
      if (!name || (ecosystem !== undefined && ecosystem.toLowerCase() !== "npm")) continue;
      for (const pkg of packages) {
        if (pkg.name !== name || pkg.version === undefined) continue;
        if (parseVersion(pkg.version) === null) continue;
        let span: Span | undefined;
        let explicit = false;
        for (const range of affected.ranges ?? []) {
          if (range.type !== undefined && !["SEMVER", "ECOSYSTEM"].includes(range.type.toUpperCase())) {
            continue;
          }
          span = spansFromEvents(range.events ?? []).find((s) => spanContains(s, pkg.version as string));
          if (span) break;
        }
        if (!span && (affected.versions ?? []).some((v) => compareVersions(v, pkg.version as string) === 0)) {
          explicit = true;
        }
        if (!span && !explicit) continue;
        const match: AdvisoryMatch = {
          advisoryId: advisory.id,
          aliases: (advisory.aliases ?? []).filter((a) => typeof a === "string"),
          packageName: pkg.name,
          version: pkg.version,
          affectedSpan: span ? describeSpan(span) : `=${pkg.version} (explicit version list)`,
          severity: severityOf(advisory, affected),
        };
        if (span?.fixed !== undefined) match.fixedVersion = span.fixed;
        if (typeof advisory.summary === "string" && advisory.summary.length > 0) {
          match.summary = advisory.summary;
        }
        const ref = (advisory.references ?? []).find(
          (r) => typeof r.url === "string" && r.url.startsWith("https://"),
        );
        if (ref?.url) match.referenceUrl = ref.url;
        matches.push(match);
      }
    }
  }
  // One finding per advisory+package even if several affected entries hit.
  const seen = new Set<string>();
  return matches
    .filter((m) => {
      const key = `${m.advisoryId}\0${m.packageName}@${m.version}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) =>
      a.packageName.localeCompare(b.packageName) || a.advisoryId.localeCompare(b.advisoryId));
}
