/**
 * Risk-based vulnerability prioritization with EPSS + CISA KEV enrichment.
 *
 * Severity alone produces an unworkable queue: every advisory gates "high",
 * so nothing is first. This module re-orders advisory matches using two
 * caller-supplied, offline enrichment feeds:
 *
 * - EPSS (FIRST): probability a CVE is exploited in the next 30 days,
 *   plus its percentile among scored CVEs.
 * - CISA KEV: CVEs known to be exploited in the wild, with the federal
 *   remediation due date and known-ransomware-campaign use.
 *
 * Nothing is fetched. A CVE with no supplied EPSS score is reported as
 * unscored (never as zero risk), and absence from a supplied KEV catalog
 * means "not in the catalog you supplied", not "never exploited".
 */
import type { AdvisoryMatch } from "./osv.js";

export interface EpssScore {
  cve: string;
  /** Probability of exploitation in the next 30 days, in [0, 1]. */
  epss: number;
  /** Percentile among scored CVEs, in [0, 1], when supplied. */
  percentile?: number;
  /** Score date (YYYY-MM-DD) when supplied. */
  date?: string;
}

export interface KevEntry {
  cve: string;
  dateAdded?: string;
  /** CISA remediation due date (YYYY-MM-DD) when supplied. */
  dueDate?: string;
  knownRansomwareCampaignUse: boolean;
  vulnerabilityName?: string;
  requiredAction?: string;
}

export type PriorityTier = "P0" | "P1" | "P2" | "P3";

/** Remediation SLA per tier, in days from prioritization time. */
export const TIER_SLA_DAYS: Readonly<Record<PriorityTier, number>> = {
  P0: 1,
  P1: 7,
  P2: 30,
  P3: 90,
};

export interface PrioritizedFinding {
  advisoryId: string;
  aliases: string[];
  /** CVE ids found in the advisory id/aliases, upper-cased, sorted. */
  cves: string[];
  packageName: string;
  version: string;
  severity: AdvisoryMatch["severity"];
  fixedVersion?: string;
  tier: PriorityTier;
  /** Explainable 0-100 composite; see scoreBreakdown for its parts. */
  score: number;
  scoreBreakdown: { severity: number; epss: number; kev: number };
  /** Highest EPSS among the finding's CVEs; absent when unscored. */
  epss?: number;
  epssPercentile?: number;
  epssCve?: string;
  /** KEV entry matched (ransomware/overdue first), when listed. */
  kev?: KevEntry;
  kevOverdue: boolean;
  /** ISO timestamp: now + tier SLA. */
  slaDueAt: string;
  /** Human-readable reasons, strongest signal first. */
  reasons: string[];
}

export interface PrioritizationResult {
  /** Findings sorted most-urgent first (tier, then score, then identity). */
  queue: PrioritizedFinding[];
  counts: Record<PriorityTier, number>;
  /** Distinct CVEs in the queue with no supplied EPSS score. */
  unscoredCves: string[];
  /** Findings whose advisory carries no CVE id, so enrichment cannot apply. */
  findingsWithoutCve: number;
}

export interface PrioritizeOptions {
  epss?: readonly EpssScore[];
  kev?: readonly KevEntry[];
  now?: Date;
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;

export function normalizeCve(value: string): string | null {
  const trimmed = value.trim().toUpperCase();
  return CVE_RE.test(trimmed) ? trimmed : null;
}

/** CVE ids named by an advisory id or its aliases. */
export function cvesOf(match: Pick<AdvisoryMatch, "advisoryId" | "aliases">): string[] {
  const found = new Set<string>();
  for (const candidate of [match.advisoryId, ...match.aliases]) {
    const cve = normalizeCve(candidate);
    if (cve !== null) found.add(cve);
  }
  return [...found].sort();
}

function parseProbability(value: unknown, field: string, cve: string): number {
  const num = typeof value === "string" ? Number(value) : value;
  if (typeof num !== "number" || !Number.isFinite(num) || num < 0 || num > 1) {
    fail(`EPSS ${field} for ${cve} must be a number in [0, 1], got ${JSON.stringify(value)}`);
  }
  return num;
}

function parseDateOnly(value: unknown, field: string, cve: string): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    fail(`${field} for ${cve} must be a YYYY-MM-DD date, got ${JSON.stringify(value)}`);
  }
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== value) {
    fail(`${field} for ${cve} is not a real calendar date: ${value}`);
  }
  return value;
}

/**
 * Parse caller-supplied EPSS data: the FIRST API shape
 * (`{ data: [{ cve, epss, percentile, date }] }`), a bare array of those
 * records, or a `{ "CVE-...": { epss, percentile } }` map. Malformed or
 * conflicting duplicate records fail closed: silently keeping one of two
 * different scores would order the queue on a coin flip.
 */
export function parseEpssScores(input: unknown): EpssScore[] {
  let records: { cve: unknown; epss: unknown; percentile?: unknown; date?: unknown }[];
  if (Array.isArray(input)) {
    records = input as typeof records;
  } else if (isRecord(input) && Array.isArray(input["data"])) {
    records = input["data"] as typeof records;
  } else if (isRecord(input)) {
    records = Object.entries(input).map(([cve, value]) => {
      if (!isRecord(value)) fail(`EPSS entry for ${cve} must be an object with an epss field`);
      return { cve, epss: value["epss"], percentile: value["percentile"], date: value["date"] };
    });
  } else {
    fail("EPSS data must be a FIRST API response, an array of records, or a CVE-keyed map");
  }
  const byCve = new Map<string, EpssScore>();
  for (const [i, raw] of records.entries()) {
    if (!isRecord(raw) || typeof raw["cve"] !== "string") {
      fail(`EPSS record at index ${i} has no string cve`);
    }
    const cve = normalizeCve(raw["cve"]);
    if (cve === null) fail(`EPSS record at index ${i} has a malformed CVE id: ${raw["cve"]}`);
    const score: EpssScore = { cve, epss: parseProbability(raw["epss"], "epss", cve) };
    if (raw["percentile"] !== undefined) {
      score.percentile = parseProbability(raw["percentile"], "percentile", cve);
    }
    if (raw["date"] !== undefined) score.date = parseDateOnly(raw["date"], "EPSS date", cve);
    const prior = byCve.get(cve);
    if (prior !== undefined) {
      if (prior.epss !== score.epss || prior.percentile !== score.percentile) {
        fail(`conflicting EPSS scores supplied for ${cve} (${prior.epss} vs ${score.epss})`);
      }
      continue;
    }
    byCve.set(cve, score);
  }
  return [...byCve.values()].sort((a, b) => a.cve.localeCompare(b.cve));
}

/**
 * Parse a caller-supplied CISA KEV catalog
 * (`{ vulnerabilities: [{ cveID, dateAdded, dueDate,
 * knownRansomwareCampaignUse: "Known" | "Unknown", ... }] }`) or a bare
 * array of those records. Unknown ransomware values fail closed rather
 * than being read as "not ransomware".
 */
export function parseKevCatalog(input: unknown): KevEntry[] {
  let records: unknown[];
  if (Array.isArray(input)) records = input;
  else if (isRecord(input) && Array.isArray(input["vulnerabilities"])) {
    records = input["vulnerabilities"];
  } else {
    fail("KEV data must be a CISA catalog object with a vulnerabilities array, or an array of records");
  }
  const byCve = new Map<string, KevEntry>();
  for (const [i, raw] of records.entries()) {
    if (!isRecord(raw)) fail(`KEV record at index ${i} must be an object`);
    const rawId = raw["cveID"] ?? raw["cve"];
    if (typeof rawId !== "string") fail(`KEV record at index ${i} has no string cveID`);
    const cve = normalizeCve(rawId);
    if (cve === null) fail(`KEV record at index ${i} has a malformed CVE id: ${rawId}`);
    const ransomwareRaw = raw["knownRansomwareCampaignUse"];
    let knownRansomwareCampaignUse: boolean;
    if (typeof ransomwareRaw === "boolean") knownRansomwareCampaignUse = ransomwareRaw;
    else if (typeof ransomwareRaw === "string" && ransomwareRaw.toLowerCase() === "known") {
      knownRansomwareCampaignUse = true;
    } else if (typeof ransomwareRaw === "string" && ransomwareRaw.toLowerCase() === "unknown") {
      knownRansomwareCampaignUse = false;
    } else if (ransomwareRaw === undefined) knownRansomwareCampaignUse = false;
    else fail(`KEV knownRansomwareCampaignUse for ${cve} must be "Known" or "Unknown"`);
    const entry: KevEntry = { cve, knownRansomwareCampaignUse };
    if (raw["dateAdded"] !== undefined) entry.dateAdded = parseDateOnly(raw["dateAdded"], "KEV dateAdded", cve);
    if (raw["dueDate"] !== undefined) entry.dueDate = parseDateOnly(raw["dueDate"], "KEV dueDate", cve);
    if (typeof raw["vulnerabilityName"] === "string") entry.vulnerabilityName = raw["vulnerabilityName"];
    if (typeof raw["requiredAction"] === "string") entry.requiredAction = raw["requiredAction"];
    const prior = byCve.get(cve);
    if (prior !== undefined) {
      if (JSON.stringify(prior) !== JSON.stringify(entry)) {
        fail(`conflicting KEV entries supplied for ${cve}`);
      }
      continue;
    }
    byCve.set(cve, entry);
  }
  return [...byCve.values()].sort((a, b) => a.cve.localeCompare(b.cve));
}

const SEVERITY_POINTS: Record<AdvisoryMatch["severity"], number> = {
  high: 40,
  medium: 25,
  low: 10,
};

/**
 * Tier rules, strongest signal wins:
 * - P0: in KEV with known ransomware use, or KEV due date already passed.
 * - P1: in KEV at all, or EPSS >= 0.5 (more likely than not exploited).
 * - P2: EPSS >= 0.1, or high severity without enrichment to downgrade it.
 * - P3: everything else (low EPSS and not high severity).
 * An unscored high-severity finding stays P2: missing data never
 * deprioritizes below the severity-only baseline.
 */
function tierOf(args: {
  severity: AdvisoryMatch["severity"];
  epss?: number;
  kev?: KevEntry;
  kevOverdue: boolean;
}): PriorityTier {
  if (args.kev && (args.kev.knownRansomwareCampaignUse || args.kevOverdue)) return "P0";
  if (args.kev) return "P1";
  if (args.epss !== undefined && args.epss >= 0.5) return "P1";
  if (args.epss !== undefined && args.epss >= 0.1) return "P2";
  if (args.severity === "high") return "P2";
  return "P3";
}

/**
 * Order advisory matches into a remediation queue. Duplicate matches for
 * the same advisory + package copy collapse to one queue entry. Score is
 * an explainable composite capped at 100: severity points (40/25/10) +
 * EPSS x 40 + 20 when KEV-listed.
 */
export function prioritizeFindings(
  matches: readonly AdvisoryMatch[],
  options: PrioritizeOptions = {},
): PrioritizationResult {
  const now = options.now ?? new Date();
  if (Number.isNaN(now.getTime())) fail("prioritization clock (now) is not a valid date");
  const epssByCve = new Map((options.epss ?? []).map((s) => [s.cve, s]));
  const kevByCve = new Map((options.kev ?? []).map((e) => [e.cve, e]));
  const today = now.toISOString().slice(0, 10);

  const seen = new Set<string>();
  const queue: PrioritizedFinding[] = [];
  const unscored = new Set<string>();
  let findingsWithoutCve = 0;

  for (const match of matches) {
    const key = `${match.advisoryId}\0${match.packageName}@${match.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const cves = cvesOf(match);
    if (cves.length === 0) findingsWithoutCve += 1;

    let bestEpss: EpssScore | undefined;
    for (const cve of cves) {
      const score = epssByCve.get(cve);
      if (score === undefined) {
        if (options.epss !== undefined) unscored.add(cve);
      } else if (bestEpss === undefined || score.epss > bestEpss.epss) {
        bestEpss = score;
      }
    }
    // Prefer the most alarming KEV entry: ransomware, then overdue, then earliest due.
    const kevCandidates = cves
      .map((cve) => kevByCve.get(cve))
      .filter((e): e is KevEntry => e !== undefined)
      .sort((a, b) => {
        if (a.knownRansomwareCampaignUse !== b.knownRansomwareCampaignUse) {
          return a.knownRansomwareCampaignUse ? -1 : 1;
        }
        return (a.dueDate ?? "9999-12-31").localeCompare(b.dueDate ?? "9999-12-31");
      });
    const kev = kevCandidates[0];
    const kevOverdue = kev?.dueDate !== undefined && kev.dueDate < today;

    const tier = tierOf({
      severity: match.severity,
      ...(bestEpss ? { epss: bestEpss.epss } : {}),
      ...(kev ? { kev } : {}),
      kevOverdue,
    });
    const breakdown = {
      severity: SEVERITY_POINTS[match.severity],
      epss: bestEpss ? Math.round(bestEpss.epss * 40 * 100) / 100 : 0,
      kev: kev ? 20 : 0,
    };
    const score = Math.min(100, breakdown.severity + breakdown.epss + breakdown.kev);

    const reasons: string[] = [];
    if (kev) {
      reasons.push(
        `CISA KEV listed (${kev.cve}${kev.dateAdded ? `, added ${kev.dateAdded}` : ""}) — known exploited in the wild`,
      );
      if (kev.knownRansomwareCampaignUse) reasons.push("known ransomware campaign use");
      if (kev.dueDate) {
        reasons.push(kevOverdue ? `KEV due date ${kev.dueDate} has passed` : `KEV due date ${kev.dueDate}`);
      }
    }
    if (bestEpss) {
      reasons.push(
        `EPSS ${bestEpss.epss.toFixed(3)} for ${bestEpss.cve}` +
          (bestEpss.percentile !== undefined
            ? ` (${(bestEpss.percentile * 100).toFixed(1)}th percentile)`
            : ""),
      );
    } else if (cves.length > 0 && options.epss !== undefined) {
      reasons.push(`no EPSS score supplied for ${cves.join(", ")} — treated as unknown, not zero`);
    } else if (cves.length === 0) {
      reasons.push("advisory carries no CVE id — EPSS/KEV enrichment cannot apply");
    }
    reasons.push(`${match.severity} advisory severity`);

    const finding: PrioritizedFinding = {
      advisoryId: match.advisoryId,
      aliases: [...match.aliases],
      cves,
      packageName: match.packageName,
      version: match.version,
      severity: match.severity,
      ...(match.fixedVersion ? { fixedVersion: match.fixedVersion } : {}),
      tier,
      score,
      scoreBreakdown: breakdown,
      ...(bestEpss
        ? {
            epss: bestEpss.epss,
            ...(bestEpss.percentile !== undefined ? { epssPercentile: bestEpss.percentile } : {}),
            epssCve: bestEpss.cve,
          }
        : {}),
      ...(kev ? { kev } : {}),
      kevOverdue,
      slaDueAt: new Date(now.getTime() + TIER_SLA_DAYS[tier] * 86_400_000).toISOString(),
      reasons,
    };
    queue.push(finding);
  }

  const tierRank: Record<PriorityTier, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
  queue.sort(
    (a, b) =>
      tierRank[a.tier] - tierRank[b.tier] ||
      b.score - a.score ||
      (b.epss ?? -1) - (a.epss ?? -1) ||
      a.packageName.localeCompare(b.packageName) ||
      a.advisoryId.localeCompare(b.advisoryId),
  );
  const counts: Record<PriorityTier, number> = { P0: 0, P1: 0, P2: 0, P3: 0 };
  for (const finding of queue) counts[finding.tier] += 1;
  return {
    queue,
    counts,
    unscoredCves: [...unscored].sort(),
    findingsWithoutCve,
  };
}

/** Human-readable remediation queue, most urgent first. */
export function renderPrioritization(result: PrioritizationResult): string {
  const lines: string[] = [
    `prioritized remediation queue: ${result.queue.length} finding(s) ` +
      `(P0 ${result.counts.P0}, P1 ${result.counts.P1}, P2 ${result.counts.P2}, P3 ${result.counts.P3})`,
  ];
  if (result.queue.length === 0) lines.push("  none");
  result.queue.forEach((finding, i) => {
    lines.push(
      `  ${i + 1}. [${finding.tier}] ${finding.packageName}@${finding.version} ${finding.advisoryId}` +
        ` score ${finding.score} — SLA due ${finding.slaDueAt.slice(0, 10)} (${TIER_SLA_DAYS[finding.tier]}d)` +
        (finding.fixedVersion ? `; upgrade to ${finding.fixedVersion} or later` : "; no fixed version declared"),
    );
    lines.push(`       ${finding.reasons.join("; ")}`);
  });
  if (result.unscoredCves.length > 0) {
    lines.push(
      `  note: no EPSS score supplied for ${result.unscoredCves.join(", ")} — unknown exploitation probability, not zero`,
    );
  }
  if (result.findingsWithoutCve > 0) {
    lines.push(
      `  note: ${result.findingsWithoutCve} finding(s) carry no CVE id, so EPSS/KEV enrichment could not apply`,
    );
  }
  return lines.join("\n");
}
