import { createHash } from "node:crypto";
import { SEVERITY_RANK, type Finding, type ScanReport, type Severity } from "./scan.js";
import { formatDependencyPath } from "./paths.js";

/**
 * Baseline diff mode: fingerprint every finding, record the set in a
 * baseline file, and later gate CI only on findings that are new
 * relative to that baseline. A baseline is an explicit record that
 * existing risks were reviewed and accepted for now — it does not
 * make those risks disappear, and existing findings stay counted and
 * visible in every report.
 */

export const BASELINE_FORMAT_VERSION = 1;

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  packageName: string;
  version?: string;
}

export interface BaselineFile {
  version: typeof BASELINE_FORMAT_VERSION;
  /** ISO timestamp of when the baseline was generated. */
  generatedAt: string;
  /** Scanner version that generated the baseline, when known. */
  scannerVersion?: string;
  /** Sorted, de-duplicated finding fingerprints. */
  fingerprints: string[];
  /** Human-readable detail per fingerprint, when recorded. */
  entries?: BaselineEntry[];
}

export interface BaselineDiff {
  /** Findings whose fingerprint is not in the baseline. These gate CI. */
  newFindings: Finding[];
  /** Findings already recorded in the baseline. Counted, never gating. */
  existingFindings: Finding[];
  /** Baseline entries no longer produced by the scan: fixed since baseline. */
  resolved: BaselineEntry[];
  counts: { new: number; existing: number; resolved: number };
}

/**
 * Normalize evidence so cosmetic drift does not mint a new finding:
 * whitespace collapses and line-number references are dropped, since
 * inserting a line above a script must not re-flag it as new risk.
 * The substance of the evidence (script names, URLs, distances) stays.
 */
export function normalizeEvidence(evidence: string): string {
  return evidence
    .replace(/\bline\s+\d+\b/gi, "line")
    .replace(/:\d+(?=[)\s,;]|$)/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Stable fingerprint of a finding: rule + package + version + evidence
 * hash. A version bump is a new finding (the risk was re-accepted for
 * new code, or not), while evidence line drift is not. The dependency
 * path is deliberately excluded: the same vulnerable copy arriving
 * through a different ancestor after a refactor is the same accepted
 * risk, not a new finding.
 */
export function fingerprintFinding(finding: Finding): string {
  const material = [
    finding.ruleId,
    finding.packageName,
    finding.version ?? "",
    normalizeEvidence(finding.evidence),
  ].join("\0");
  return createHash("sha256").update(material, "utf8").digest("hex").slice(0, 32);
}

export interface BuildBaselineOptions {
  now?: Date;
  scannerVersion?: string;
}

export function buildBaseline(report: ScanReport, options: BuildBaselineOptions = {}): BaselineFile {
  const byFingerprint = new Map<string, BaselineEntry>();
  for (const finding of report.findings) {
    const fingerprint = fingerprintFinding(finding);
    if (!byFingerprint.has(fingerprint)) {
      const entry: BaselineEntry = {
        fingerprint,
        ruleId: finding.ruleId,
        packageName: finding.packageName,
      };
      if (finding.version !== undefined) entry.version = finding.version;
      byFingerprint.set(fingerprint, entry);
    }
  }
  const entries = [...byFingerprint.values()].sort((a, b) =>
    a.fingerprint.localeCompare(b.fingerprint),
  );
  const baseline: BaselineFile = {
    version: BASELINE_FORMAT_VERSION,
    generatedAt: (options.now ?? new Date()).toISOString(),
    fingerprints: entries.map((e) => e.fingerprint),
    entries,
  };
  if (options.scannerVersion !== undefined) baseline.scannerVersion = options.scannerVersion;
  return baseline;
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: malformed baseline: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const FINGERPRINT_RE = /^[0-9a-f]{32}$/;

/**
 * Parse and validate a baseline file. Malformed baselines fail closed
 * with a named error: silently treating a broken baseline as empty
 * would re-flag every accepted finding, and treating it as full
 * would wave new risks through. Neither is acceptable in a CI gate.
 */
export function parseBaseline(value: unknown): BaselineFile {
  if (!isRecord(value)) fail("expected a JSON object");
  if (value["version"] !== BASELINE_FORMAT_VERSION) {
    fail(`expected "version": ${BASELINE_FORMAT_VERSION}, got ${JSON.stringify(value["version"])}`);
  }
  const generatedAt = value["generatedAt"];
  if (typeof generatedAt !== "string" || Number.isNaN(Date.parse(generatedAt))) {
    fail(`"generatedAt" must be an ISO timestamp string`);
  }
  const scannerVersion = value["scannerVersion"];
  if (scannerVersion !== undefined && typeof scannerVersion !== "string") {
    fail(`"scannerVersion" must be a string when present`);
  }
  const rawFingerprints = value["fingerprints"];
  if (!Array.isArray(rawFingerprints)) fail(`"fingerprints" must be an array`);
  const fingerprints: string[] = [];
  const seen = new Set<string>();
  for (const fp of rawFingerprints) {
    if (typeof fp !== "string" || !FINGERPRINT_RE.test(fp)) {
      fail(`each fingerprint must be 32 lowercase hex characters, got ${JSON.stringify(fp)}`);
    }
    if (!seen.has(fp)) {
      seen.add(fp);
      fingerprints.push(fp);
    }
  }
  fingerprints.sort();

  let entries: BaselineEntry[] | undefined;
  const rawEntries = value["entries"];
  if (rawEntries !== undefined) {
    if (!Array.isArray(rawEntries)) fail(`"entries" must be an array when present`);
    entries = [];
    for (const raw of rawEntries) {
      if (!isRecord(raw)) fail(`each entry must be an object`);
      const fingerprint = raw["fingerprint"];
      const ruleId = raw["ruleId"];
      const packageName = raw["packageName"];
      const version = raw["version"];
      if (typeof fingerprint !== "string" || !FINGERPRINT_RE.test(fingerprint)) {
        fail(`entry fingerprint must be 32 lowercase hex characters`);
      }
      if (!seen.has(fingerprint)) {
        fail(`entry fingerprint ${fingerprint} is not listed in "fingerprints"`);
      }
      if (typeof ruleId !== "string" || ruleId.length === 0) fail(`entry "ruleId" must be a string`);
      if (typeof packageName !== "string" || packageName.length === 0) {
        fail(`entry "packageName" must be a string`);
      }
      if (version !== undefined && typeof version !== "string") {
        fail(`entry "version" must be a string when present`);
      }
      const entry: BaselineEntry = { fingerprint, ruleId, packageName };
      if (version !== undefined) entry.version = version;
      entries.push(entry);
    }
  }

  const baseline: BaselineFile = { version: BASELINE_FORMAT_VERSION, generatedAt, fingerprints };
  if (scannerVersion !== undefined) baseline.scannerVersion = scannerVersion;
  if (entries !== undefined) baseline.entries = entries;
  return baseline;
}

export function diffBaseline(report: ScanReport, baseline: BaselineFile): BaselineDiff {
  const known = new Set(baseline.fingerprints);
  const newFindings: Finding[] = [];
  const existingFindings: Finding[] = [];
  const stillPresent = new Set<string>();
  for (const finding of report.findings) {
    const fingerprint = fingerprintFinding(finding);
    if (known.has(fingerprint)) {
      existingFindings.push(finding);
      stillPresent.add(fingerprint);
    } else {
      newFindings.push(finding);
    }
  }
  const entryByFingerprint = new Map((baseline.entries ?? []).map((e) => [e.fingerprint, e]));
  const resolved: BaselineEntry[] = baseline.fingerprints
    .filter((fp) => !stillPresent.has(fp))
    .map((fp) => entryByFingerprint.get(fp) ?? { fingerprint: fp, ruleId: "unknown", packageName: "unknown" });
  return {
    newFindings,
    existingFindings,
    resolved,
    counts: { new: newFindings.length, existing: existingFindings.length, resolved: resolved.length },
  };
}

/** Exit code in baseline mode: only new findings gate, at/above `failOn`. */
export function exitCodeForDiff(diff: BaselineDiff, failOn: Severity = "high"): number {
  const threshold = SEVERITY_RANK[failOn];
  return diff.newFindings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
}

export interface BaselineUpdateSummary {
  added: string[];
  removed: string[];
}

/** Fingerprints a baseline rewrite would add and remove, for review output. */
export function summarizeBaselineUpdate(
  previous: BaselineFile | null,
  next: BaselineFile,
): BaselineUpdateSummary {
  const before = new Set(previous?.fingerprints ?? []);
  const after = new Set(next.fingerprints);
  return {
    added: next.fingerprints.filter((fp) => !before.has(fp)),
    removed: (previous?.fingerprints ?? []).filter((fp) => !after.has(fp)),
  };
}

function findingLine(f: Finding): string {
  const where = f.version ? `${f.packageName}@${f.version}` : f.packageName;
  return `[${f.severity.toUpperCase()}] ${f.ruleId} ${where} — ${f.evidence}`;
}

export function renderBaselineHumanReport(report: ScanReport, diff: BaselineDiff): string {
  const lines: string[] = [];
  lines.push(`npm-supply-chain-scan: ${report.packagesScanned} locked package(s) scanned (baseline mode)`);
  lines.push(
    `baseline diff: ${diff.counts.new} new, ${diff.counts.existing} existing (accepted in baseline), ${diff.counts.resolved} resolved since baseline`,
  );
  lines.push("new findings (these gate CI):");
  if (diff.newFindings.length === 0) lines.push("  none");
  for (const f of diff.newFindings) {
    lines.push(`  ${findingLine(f)}`);
    lines.push(`      ${f.message}`);
    if (f.dependencyPath) lines.push(`      ${formatDependencyPath(f.dependencyPath)}`);
  }
  lines.push("existing findings (in baseline, not gating):");
  if (diff.existingFindings.length === 0) lines.push("  none");
  for (const f of diff.existingFindings) lines.push(`  ${findingLine(f)}`);
  lines.push("resolved since baseline:");
  if (diff.resolved.length === 0) lines.push("  none");
  for (const e of diff.resolved) {
    const where = e.version ? `${e.packageName}@${e.version}` : e.packageName;
    lines.push(`  ${e.ruleId} ${where} (${e.fingerprint})`);
  }
  return lines.join("\n");
}

export function renderBaselineJsonReport(report: ScanReport, diff: BaselineDiff): string {
  return JSON.stringify(
    {
      packagesScanned: report.packagesScanned,
      counts: report.counts,
      baseline: {
        counts: diff.counts,
        newFindings: diff.newFindings.map((f) => ({ ...f, fingerprint: fingerprintFinding(f) })),
        existingFindings: diff.existingFindings.map((f) => ({
          ...f,
          fingerprint: fingerprintFinding(f),
        })),
        resolved: diff.resolved,
      },
    },
    null,
    2,
  );
}
