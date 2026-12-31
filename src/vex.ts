/**
 * VEX statements and suppression governance.
 *
 * A scanner match says "this locked version is in an advisory range". A VEX
 * (Vulnerability Exploitability eXchange) statement is an analyst's judgment
 * about that match in this product: affected, not_affected (with a named
 * justification), fixed, or under_investigation. This module is the
 * exchange + governance layer for those judgments — it never decides
 * exploitability itself, and it honors a suppression only while the
 * statement is current, justified, and uncontradicted:
 *
 * - `not_affected` without a justification code fails closed at parse time.
 * - An expired statement stops suppressing and the alert returns, named.
 * - A `not_affected` claim on a CISA KEV-listed CVE is a named conflict and
 *   does not suppress: known-exploited findings are never waved through
 *   silently.
 * - `under_investigation` still gates, and an investigation that outlives
 *   its budget is named overdue instead of aging quietly.
 * - A `fixed` claim against a version that still matches the advisory is a
 *   named contradiction, not a suppression.
 *
 * Combination order with the baseline is pinned: VEX is evaluated first,
 * then a baseline acceptance may also suppress; both suppressors are named
 * when both apply, and VEX alerts (expired, conflict, overdue) stay visible
 * even when the baseline is what turns the gate off.
 */
import type { AdvisoryMatch } from "./osv.js";
import { cvesOf, TIER_SLA_DAYS, type KevEntry, type PrioritizationResult, type PriorityTier } from "./prioritize.js";
import { npmPurl } from "./sbom.js";

export type VexStatus = "affected" | "not_affected" | "fixed" | "under_investigation";

/** CycloneDX VEX justification codes; required for `not_affected`. */
export type VexJustification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_not_in_execute_path"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "inline_mitigations_already_exist";

export const VEX_JUSTIFICATIONS: readonly VexJustification[] = [
  "component_not_present",
  "vulnerable_code_not_present",
  "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary",
  "inline_mitigations_already_exist",
];

export interface VexStatement {
  /** Advisory id or alias (CVE/GHSA) the judgment is about. */
  vulnerabilityId: string;
  packageName: string;
  /** Locked version judged; absent means the judgment covers any version. */
  version?: string;
  status: VexStatus;
  /** Required iff status is not_affected; rejected otherwise. */
  justification?: VexJustification;
  /** Analyst explanation, e.g. why the code path is unreachable. */
  impactStatement?: string;
  /** Planned remediation for affected / under_investigation statements. */
  actionStatement?: string;
  author: string;
  /** ISO timestamp the judgment was made. */
  timestamp: string;
  /** ISO timestamp after which the judgment must be re-made. */
  expiresAt?: string;
}

export type VexAlertCode =
  | "VEX_EXPIRED"
  | "VEX_NOT_YET_EFFECTIVE"
  | "VEX_KEV_CONFLICT"
  | "VEX_FIXED_BUT_MATCHED"
  | "VEX_INVESTIGATION_OVERDUE"
  | "VEX_STATEMENT_CONFLICT";

export interface VexDisposition {
  advisoryId: string;
  packageName: string;
  version: string;
  severity: AdvisoryMatch["severity"];
  /** True when this match still counts against the gate. */
  gating: boolean;
  /** Who turned the gate off, in evaluation order; empty when gating. */
  suppressedBy: ("vex" | "baseline")[];
  /** Governing statement status; absent when no statement covers the match. */
  status?: VexStatus;
  justification?: VexJustification;
  author?: string;
  /** Governance alerts, named even when a baseline suppresses the gate. */
  alerts: VexAlertCode[];
  reasons: string[];
}

export interface VexEvaluation {
  dispositions: VexDisposition[];
  counts: {
    total: number;
    gating: number;
    suppressedByVex: number;
    suppressedByBaseline: number;
    uncovered: number;
    alerts: number;
  };
  /** Statements covering no current match: stale judgments to prune. */
  orphanStatements: VexStatement[];
}

export interface EvaluateVexOptions {
  now?: Date;
  /** KEV entries (or bare CVE ids) a not_affected claim must not silence. */
  kev?: readonly (KevEntry | string)[];
  /** Match keys (see vexMatchKey) already accepted in a baseline. */
  baselineKeys?: ReadonlySet<string>;
  /** Days an under_investigation statement may age before it is overdue. */
  investigationBudgetDays?: number;
}

export const DEFAULT_INVESTIGATION_BUDGET_DAYS = 30;

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: malformed VEX: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function reqString(raw: Record<string, unknown>, field: string, where: string): string {
  const value = raw[field];
  if (typeof value !== "string" || value.trim().length === 0) {
    fail(`${where} needs a non-empty string \`${field}\``);
  }
  return value.trim();
}

function optString(raw: Record<string, unknown>, field: string, where: string): string | undefined {
  const value = raw[field];
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.trim().length === 0) {
    fail(`${where} \`${field}\` must be a non-empty string when present`);
  }
  return value.trim();
}

function reqTimestamp(value: string, field: string, where: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) fail(`${where} \`${field}\` is not an ISO timestamp: ${value}`);
  return parsed.toISOString();
}

const STATUSES: readonly string[] = ["affected", "not_affected", "fixed", "under_investigation"];

/** Validate one normalized statement; the justification gate lives here. */
function validateStatement(stmt: VexStatement, where: string): VexStatement {
  if (!STATUSES.includes(stmt.status)) {
    fail(`${where} status must be one of ${STATUSES.join("/")}, got ${JSON.stringify(stmt.status)}`);
  }
  if (stmt.status === "not_affected") {
    if (stmt.justification === undefined) {
      fail(
        `${where} is not_affected without a justification code — an unjustified ` +
          `suppression is refused (one of ${VEX_JUSTIFICATIONS.join("/")})`,
      );
    }
    if (!VEX_JUSTIFICATIONS.includes(stmt.justification)) {
      fail(`${where} justification ${JSON.stringify(stmt.justification)} is not a known VEX code`);
    }
  } else if (stmt.justification !== undefined) {
    fail(`${where} carries a justification but status is ${stmt.status}; justification is not_affected-only`);
  }
  stmt.timestamp = reqTimestamp(stmt.timestamp, "timestamp", where);
  if (stmt.expiresAt !== undefined) {
    stmt.expiresAt = reqTimestamp(stmt.expiresAt, "expiresAt", where);
    if (stmt.expiresAt <= stmt.timestamp) {
      fail(`${where} expiresAt must be after timestamp (${stmt.expiresAt} <= ${stmt.timestamp})`);
    }
  }
  return stmt;
}

/** Parse an npm purl (`pkg:npm/%40scope/name@1.0.0`) into name + version. */
function parseNpmPurl(purl: string, where: string): { packageName: string; version?: string } {
  const match = /^pkg:npm\/(.+)$/.exec(purl.trim());
  if (!match) fail(`${where} product id is not an npm purl: ${purl}`);
  const rest = match[1] as string;
  const at = rest.lastIndexOf("@");
  const path = at > 0 ? rest.slice(0, at) : rest;
  const version = at > 0 ? decodeURIComponent(rest.slice(at + 1)) : undefined;
  const parts = path.split("/").map((p) => decodeURIComponent(p));
  if (parts.some((p) => p.length === 0) || parts.length > 2) {
    fail(`${where} product id is not an npm purl: ${purl}`);
  }
  const packageName = parts.join("/");
  return version !== undefined && version.length > 0 ? { packageName, version } : { packageName };
}

function parseFlatStatement(raw: unknown, i: number): VexStatement {
  const where = `statement at index ${i}`;
  if (!isRecord(raw)) fail(`${where} must be an object`);
  const stmt: VexStatement = {
    vulnerabilityId: reqString(raw, "vulnerabilityId", where),
    packageName: reqString(raw, "packageName", where),
    status: reqString(raw, "status", where) as VexStatus,
    author: reqString(raw, "author", where),
    timestamp: reqString(raw, "timestamp", where),
  };
  const version = optString(raw, "version", where);
  if (version !== undefined) stmt.version = version;
  const justification = optString(raw, "justification", where);
  if (justification !== undefined) stmt.justification = justification as VexJustification;
  const impact = optString(raw, "impactStatement", where);
  if (impact !== undefined) stmt.impactStatement = impact;
  const action = optString(raw, "actionStatement", where);
  if (action !== undefined) stmt.actionStatement = action;
  const expiresAt = optString(raw, "expiresAt", where);
  if (expiresAt !== undefined) stmt.expiresAt = expiresAt;
  return validateStatement(stmt, where);
}

/**
 * Parse caller-supplied VEX data. Accepted shapes:
 * - an OpenVEX-shaped document (`{ author, timestamp, statements: [...] }`
 *   with `vulnerability.name`, `products[].@id` npm purls, `status`,
 *   `justification`, `impact_statement`, `action_statement`; per-statement
 *   governance extensions `x-author` / `x-expires-at` are honored), or
 * - a flat `{ statements: [...] }` / bare array of VexStatement records.
 * Malformed statements fail closed: a broken suppression file must never
 * read as "everything is fine" or as "no suppressions".
 */
export function parseVexStatements(input: unknown): VexStatement[] {
  let list: unknown[];
  let docAuthor: string | undefined;
  let docTimestamp: string | undefined;
  if (Array.isArray(input)) {
    list = input;
  } else if (isRecord(input) && Array.isArray(input["statements"])) {
    list = input["statements"];
    if (typeof input["author"] === "string") docAuthor = input["author"];
    if (typeof input["timestamp"] === "string") docTimestamp = input["timestamp"];
  } else {
    fail("expected an OpenVEX document, an object with a `statements` array, or a bare array");
  }
  const statements: VexStatement[] = [];
  list.forEach((raw, i) => {
    const where = `statement at index ${i}`;
    if (!isRecord(raw)) fail(`${where} must be an object`);
    if (typeof raw["vulnerabilityId"] === "string") {
      statements.push(parseFlatStatement(raw, i));
      return;
    }
    // OpenVEX shape: one statement may name several products.
    const vuln = raw["vulnerability"];
    const vulnerabilityId =
      isRecord(vuln) && typeof vuln["name"] === "string" ? vuln["name"].trim() : "";
    if (vulnerabilityId.length === 0) fail(`${where} has no vulnerability.name`);
    const products = raw["products"];
    if (!Array.isArray(products) || products.length === 0) {
      fail(`${where} needs a non-empty products array of npm purls`);
    }
    const author =
      optString(raw, "x-author", where) ?? docAuthor ??
      fail(`${where} has no author (set x-author per statement or author on the document)`);
    const timestamp =
      optString(raw, "timestamp", where) ?? docTimestamp ??
      fail(`${where} has no timestamp (set it per statement or on the document)`);
    for (const product of products) {
      const id = isRecord(product) ? product["@id"] : undefined;
      if (typeof id !== "string") fail(`${where} product entries need an "@id" npm purl`);
      const { packageName, version } = parseNpmPurl(id, where);
      const stmt: VexStatement = {
        vulnerabilityId,
        packageName,
        status: reqString(raw, "status", where) as VexStatus,
        author: author as string,
        timestamp: timestamp as string,
      };
      if (version !== undefined) stmt.version = version;
      const justification = optString(raw, "justification", where);
      if (justification !== undefined) stmt.justification = justification as VexJustification;
      const impact = optString(raw, "impact_statement", where);
      if (impact !== undefined) stmt.impactStatement = impact;
      const action = optString(raw, "action_statement", where);
      if (action !== undefined) stmt.actionStatement = action;
      const expiresAt = optString(raw, "x-expires-at", where);
      if (expiresAt !== undefined) stmt.expiresAt = expiresAt;
      statements.push(validateStatement(stmt, where));
    }
  });
  return statements;
}

/** Stable identity of an advisory match, for baseline combination. */
export function vexMatchKey(match: Pick<AdvisoryMatch, "advisoryId" | "packageName" | "version">): string {
  return `${match.advisoryId}\0${match.packageName}@${match.version}`;
}

function statementCovers(stmt: VexStatement, match: AdvisoryMatch): boolean {
  if (stmt.packageName !== match.packageName) return false;
  if (stmt.version !== undefined && stmt.version !== match.version) return false;
  const wanted = stmt.vulnerabilityId.toUpperCase();
  return [match.advisoryId, ...match.aliases].some((id) => id.toUpperCase() === wanted);
}

/**
 * Evaluate advisory matches against VEX statements. The newest statement
 * covering a match governs; same-timestamp statements that disagree fail
 * closed as a named conflict. A statement is current while
 * timestamp <= now < expiresAt (the expiry instant itself is expired).
 */
export function evaluateVex(
  matches: readonly AdvisoryMatch[],
  statements: readonly VexStatement[],
  options: EvaluateVexOptions = {},
): VexEvaluation {
  const now = options.now ?? new Date();
  if (Number.isNaN(now.getTime())) fail("evaluation clock (now) is not a valid date");
  const budgetDays = options.investigationBudgetDays ?? DEFAULT_INVESTIGATION_BUDGET_DAYS;
  if (!Number.isFinite(budgetDays) || budgetDays <= 0) {
    fail(`investigationBudgetDays must be a positive number, got ${budgetDays}`);
  }
  const kevCves = new Set(
    (options.kev ?? []).map((e) => (typeof e === "string" ? e : e.cve).trim().toUpperCase()),
  );
  const covered = new Set<VexStatement>();
  const dispositions: VexDisposition[] = [];
  const seenMatches = new Set<string>();

  for (const match of matches) {
    const key = vexMatchKey(match);
    if (seenMatches.has(key)) continue;
    seenMatches.add(key);
    const covering = statements.filter((s) => statementCovers(s, match));
    covering.forEach((s) => covered.add(s));
    const disposition: VexDisposition = {
      advisoryId: match.advisoryId,
      packageName: match.packageName,
      version: match.version,
      severity: match.severity,
      gating: true,
      suppressedBy: [],
      alerts: [],
      reasons: [],
    };

    if (covering.length === 0) {
      disposition.reasons.push("no VEX statement covers this match — gates as unjudged");
    } else {
      const newest = Math.max(...covering.map((s) => Date.parse(s.timestamp)));
      const governing = covering.filter((s) => Date.parse(s.timestamp) === newest);
      const distinct = new Map(governing.map((s) => [JSON.stringify(s), s]));
      const statuses = new Set([...distinct.values()].map((s) => s.status));
      if (statuses.size > 1) {
        disposition.alerts.push("VEX_STATEMENT_CONFLICT");
        disposition.reasons.push(
          `conflicting VEX statements at ${new Date(newest).toISOString()} ` +
            `(${[...statuses].sort().join(" vs ")}) — fail closed, gates until resolved`,
        );
      } else {
        const stmt = [...distinct.values()][0] as VexStatement;
        disposition.status = stmt.status;
        disposition.author = stmt.author;
        if (stmt.justification !== undefined) disposition.justification = stmt.justification;
        const issued = Date.parse(stmt.timestamp);
        const expires = stmt.expiresAt !== undefined ? Date.parse(stmt.expiresAt) : undefined;
        if (now.getTime() < issued) {
          disposition.alerts.push("VEX_NOT_YET_EFFECTIVE");
          disposition.reasons.push(
            `VEX ${stmt.status} by ${stmt.author} is dated ${stmt.timestamp}, in the future — not yet effective, gates`,
          );
        } else if (expires !== undefined && now.getTime() >= expires) {
          disposition.alerts.push("VEX_EXPIRED");
          disposition.reasons.push(
            `VEX ${stmt.status} by ${stmt.author} expired at ${stmt.expiresAt} — ` +
              `suppression lapsed, alert restored until re-judged`,
          );
        } else if (stmt.status === "not_affected") {
          const kevHit = cvesOf(match).filter((cve) => kevCves.has(cve));
          if (kevHit.length > 0) {
            disposition.alerts.push("VEX_KEV_CONFLICT");
            disposition.reasons.push(
              `VEX not_affected (${stmt.justification}) by ${stmt.author} conflicts with ` +
                `CISA KEV listing ${kevHit.join(", ")} — known-exploited findings are ` +
                `never suppressed silently, gates`,
            );
          } else {
            disposition.gating = false;
            disposition.suppressedBy.push("vex");
            disposition.reasons.push(
              `VEX not_affected (${stmt.justification}) by ${stmt.author}` +
                (stmt.impactStatement ? `: ${stmt.impactStatement}` : "") +
                (stmt.expiresAt ? ` — valid until ${stmt.expiresAt}` : ""),
            );
          }
        } else if (stmt.status === "affected") {
          disposition.reasons.push(
            `VEX affected confirmed by ${stmt.author}` +
              (stmt.actionStatement ? ` — action: ${stmt.actionStatement}` : "") +
              " — gates",
          );
        } else if (stmt.status === "fixed") {
          disposition.alerts.push("VEX_FIXED_BUT_MATCHED");
          disposition.reasons.push(
            `VEX fixed claimed by ${stmt.author} but ${match.packageName}@${match.version} ` +
              `still matches ${match.advisoryId} — contradiction, gates until the lockfile moves`,
          );
        } else {
          const ageDays = (now.getTime() - issued) / 86_400_000;
          if (ageDays > budgetDays) {
            disposition.alerts.push("VEX_INVESTIGATION_OVERDUE");
            disposition.reasons.push(
              `VEX under_investigation by ${stmt.author} for ${Math.floor(ageDays)}d ` +
                `(budget ${budgetDays}d) — overdue, escalate the judgment; gates`,
            );
          } else {
            disposition.reasons.push(
              `VEX under_investigation by ${stmt.author} (${Math.floor(ageDays)}d of ` +
                `${budgetDays}d budget) — gates while unjudged`,
            );
          }
        }
      }
    }

    // Baseline combination, pinned order: VEX first, baseline second.
    if (options.baselineKeys?.has(key)) {
      if (disposition.gating) {
        disposition.gating = false;
        disposition.suppressedBy.push("baseline");
        disposition.reasons.push("also accepted in the baseline — gate off via baseline, VEX alerts above stand");
      } else {
        disposition.suppressedBy.push("baseline");
        disposition.reasons.push("also accepted in the baseline — removing either suppressor alone keeps the gate off");
      }
    }
    dispositions.push(disposition);
  }

  dispositions.sort(
    (a, b) =>
      Number(b.gating) - Number(a.gating) ||
      a.packageName.localeCompare(b.packageName) ||
      a.advisoryId.localeCompare(b.advisoryId),
  );
  return {
    dispositions,
    counts: {
      total: dispositions.length,
      gating: dispositions.filter((d) => d.gating).length,
      suppressedByVex: dispositions.filter((d) => d.suppressedBy.includes("vex")).length,
      suppressedByBaseline: dispositions.filter((d) => d.suppressedBy.includes("baseline")).length,
      uncovered: dispositions.filter((d) => d.status === undefined && d.alerts.length === 0).length,
      alerts: dispositions.reduce((n, d) => n + d.alerts.length, 0),
    },
    orphanStatements: statements.filter((s) => !covered.has(s)),
  };
}

export interface DraftVexOptions {
  author: string;
  now?: Date;
  /** Days until the draft judgment must be made; default the budget. */
  expiresInDays?: number;
}

/**
 * Draft statements for advisory matches: every match starts life as
 * under_investigation with an expiry, never auto-judged not_affected.
 * Analysts edit status/justification; the gate honors the result.
 */
export function draftVexStatements(
  matches: readonly AdvisoryMatch[],
  options: DraftVexOptions,
): VexStatement[] {
  if (typeof options.author !== "string" || options.author.trim().length === 0) {
    fail("drafting VEX statements needs an author");
  }
  const now = options.now ?? new Date();
  if (Number.isNaN(now.getTime())) fail("draft clock (now) is not a valid date");
  const expiresInDays = options.expiresInDays ?? DEFAULT_INVESTIGATION_BUDGET_DAYS;
  if (!Number.isFinite(expiresInDays) || expiresInDays <= 0) {
    fail(`expiresInDays must be a positive number, got ${expiresInDays}`);
  }
  const seen = new Set<string>();
  const drafts: VexStatement[] = [];
  for (const match of matches) {
    const key = vexMatchKey(match);
    if (seen.has(key)) continue;
    seen.add(key);
    drafts.push({
      vulnerabilityId: match.advisoryId,
      packageName: match.packageName,
      version: match.version,
      status: "under_investigation",
      actionStatement:
        `triage ${match.advisoryId} in ${match.packageName}@${match.version}` +
        (match.fixedVersion ? `; fixed in ${match.fixedVersion}` : "; no fixed version declared"),
      author: options.author.trim(),
      timestamp: now.toISOString(),
      expiresAt: new Date(now.getTime() + expiresInDays * 86_400_000).toISOString(),
    });
  }
  return drafts.sort(
    (a, b) => a.packageName.localeCompare(b.packageName) || a.vulnerabilityId.localeCompare(b.vulnerabilityId),
  );
}

export interface VexDocumentOptions {
  author: string;
  now?: Date;
  /** Document id; defaults to a timestamped urn. */
  id?: string;
}

/**
 * Export statements as an OpenVEX-shaped document. Governance fields that
 * OpenVEX has no slot for ride as `x-author` / `x-expires-at` extensions,
 * which parseVexStatements reads back — export then re-import is lossless.
 */
export function buildVexDocument(
  statements: readonly VexStatement[],
  options: VexDocumentOptions,
): Record<string, unknown> {
  if (typeof options.author !== "string" || options.author.trim().length === 0) {
    fail("exporting a VEX document needs an author");
  }
  const now = options.now ?? new Date();
  if (Number.isNaN(now.getTime())) fail("export clock (now) is not a valid date");
  const validated = statements.map((s, i) => validateStatement({ ...s }, `statement at index ${i}`));
  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": options.id ?? `urn:npm-supply-chain-scan:vex:${now.toISOString()}`,
    author: options.author.trim(),
    timestamp: now.toISOString(),
    version: 1,
    statements: validated.map((s) => ({
      vulnerability: { name: s.vulnerabilityId },
      products: [{ "@id": npmPurl(s.packageName, s.version) }],
      status: s.status,
      ...(s.justification !== undefined ? { justification: s.justification } : {}),
      ...(s.impactStatement !== undefined ? { impact_statement: s.impactStatement } : {}),
      ...(s.actionStatement !== undefined ? { action_statement: s.actionStatement } : {}),
      timestamp: s.timestamp,
      "x-author": s.author,
      ...(s.expiresAt !== undefined ? { "x-expires-at": s.expiresAt } : {}),
    })),
  };
}

export function renderVexDocument(
  statements: readonly VexStatement[],
  options: VexDocumentOptions,
): string {
  return JSON.stringify(buildVexDocument(statements, options), null, 2);
}

/**
 * Fold a VEX evaluation into a prioritization queue: valid not_affected
 * findings leave the queue (named in the evaluation, never silently),
 * overdue investigations and KEV conflicts bump one tier (capped at P0),
 * and every surviving finding carries its VEX reason. SLA dates follow
 * the bumped tier.
 */
export function applyVexToQueue(
  result: PrioritizationResult,
  evaluation: VexEvaluation,
  options: { now?: Date } = {},
): PrioritizationResult {
  const now = options.now ?? new Date();
  const byKey = new Map(
    evaluation.dispositions.map((d) => [
      `${d.advisoryId}\0${d.packageName}@${d.version}`,
      d,
    ]),
  );
  const bump: Record<PriorityTier, PriorityTier> = { P0: "P0", P1: "P0", P2: "P1", P3: "P2" };
  const tierRank: Record<PriorityTier, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
  const queue = result.queue
    .filter((f) => {
      const d = byKey.get(`${f.advisoryId}\0${f.packageName}@${f.version}`);
      return d === undefined || d.gating;
    })
    .map((f) => {
      const d = byKey.get(`${f.advisoryId}\0${f.packageName}@${f.version}`);
      if (d === undefined) return f;
      const escalate =
        d.alerts.includes("VEX_INVESTIGATION_OVERDUE") || d.alerts.includes("VEX_KEV_CONFLICT");
      const tier = escalate ? bump[f.tier] : f.tier;
      return {
        ...f,
        tier,
        slaDueAt: new Date(now.getTime() + TIER_SLA_DAYS[tier] * 86_400_000).toISOString(),
        reasons: [
          ...(escalate && tier !== f.tier
            ? [`VEX governance escalated ${f.tier} -> ${tier} (${d.alerts.join(", ")})`]
            : []),
          ...d.reasons.map((r) => `VEX: ${r}`),
          ...f.reasons,
        ],
      };
    })
    .sort(
      (a, b) =>
        tierRank[a.tier] - tierRank[b.tier] ||
        b.score - a.score ||
        a.packageName.localeCompare(b.packageName) ||
        a.advisoryId.localeCompare(b.advisoryId),
    );
  const counts: Record<PriorityTier, number> = { P0: 0, P1: 0, P2: 0, P3: 0 };
  for (const f of queue) counts[f.tier] += 1;
  return { ...result, queue, counts };
}

/** Human-readable VEX governance section, gating findings first. */
export function renderVexEvaluation(evaluation: VexEvaluation): string {
  const { counts } = evaluation;
  const lines: string[] = [
    `VEX governance: ${counts.total} advisory match(es), ${counts.gating} gating, ` +
      `${counts.suppressedByVex} suppressed by VEX, ${counts.suppressedByBaseline} by baseline, ` +
      `${counts.uncovered} uncovered, ${counts.alerts} governance alert(s)`,
  ];
  if (evaluation.dispositions.length === 0) lines.push("  none");
  for (const d of evaluation.dispositions) {
    const tag = d.gating ? "GATES" : `suppressed (${d.suppressedBy.join("+")})`;
    lines.push(
      `  [${tag}] ${d.packageName}@${d.version} ${d.advisoryId}` +
        (d.status ? ` — ${d.status}` : "") +
        (d.alerts.length > 0 ? ` — ${d.alerts.join(", ")}` : ""),
    );
    lines.push(`       ${d.reasons.join("; ")}`);
  }
  for (const s of evaluation.orphanStatements) {
    lines.push(
      `  [orphan] ${s.packageName}${s.version ? `@${s.version}` : ""} ${s.vulnerabilityId} ` +
        `${s.status} by ${s.author} — covers no current match, prune or re-check`,
    );
  }
  return lines.join("\n");
}
