/**
 * OpenSSF Scorecard ingestion gate.
 *
 * Scorecard rates a source repository's security practices (branch
 * protection, dangerous workflows, token permissions, maintained-ness,
 * known vulnerabilities, ...) as an aggregate 0-10 score plus per-check
 * 0-10 scores, where -1 means the check was inconclusive. This module
 * ingests Scorecard JSON the caller already collected (for example from
 * the Scorecard API or a CI artifact) and gates locked dependencies on
 * it. It never fetches anything and never recomputes a score: the
 * aggregate is transcribed, not re-derived, because Scorecard's
 * weighting is Scorecard's to change.
 *
 * Fail-closed rules, each named in the verdict:
 * - A package with no supplied scorecard gates when coverage is
 *   required (the default): "no data" is not "good posture".
 * - A scorecard whose repository does not match the package's expected
 *   repository does not count: another repo's good score must not wave
 *   this dependency through.
 * - A stale scorecard (older than the policy budget) and a future-dated
 *   one both gate; posture evidence has a shelf life.
 * - An inconclusive (-1) result on a check with a policy minimum gates
 *   by default instead of being averaged away.
 * - Waivers are the only way past a violation, and a waiver must name
 *   the package, the exact violation, a justification, an author, and
 *   an expiry. An expired waiver stops waiving and is named.
 */

export const SCORECARD_CHECKS: readonly string[] = [
  "Binary-Artifacts",
  "Branch-Protection",
  "CI-Tests",
  "CII-Best-Practices",
  "Code-Review",
  "Contributors",
  "Dangerous-Workflow",
  "Dependency-Update-Tool",
  "Fuzzing",
  "License",
  "Maintained",
  "Packaging",
  "Pinned-Dependencies",
  "SAST",
  "Security-Policy",
  "Signed-Releases",
  "Token-Permissions",
  "Vulnerabilities",
];

export interface ScorecardCheck {
  name: string;
  /** Integer 0-10, or -1 when Scorecard could not determine the check. */
  score: number;
  reason?: string;
  details?: string[];
}

export interface Scorecard {
  /** Repository as Scorecard names it, e.g. "github.com/org/repo". */
  repoName: string;
  repoCommit?: string;
  /** ISO date/timestamp the scorecard was produced. */
  date: string;
  /** Aggregate 0-10, transcribed from Scorecard, never recomputed. */
  score: number;
  checks: ScorecardCheck[];
  scorecardVersion?: string;
}

export interface ScorecardEntry {
  packageName: string;
  /** Repository the package is expected to come from, when known. */
  expectedRepo?: string;
  scorecard: Scorecard;
}

export type ScorecardViolationCode =
  | "SCORECARD_MISSING"
  | "SCORECARD_REPO_MISMATCH"
  | "SCORECARD_STALE"
  | "SCORECARD_FUTURE_DATED"
  | "SCORECARD_AGGREGATE_BELOW_MIN"
  | "SCORECARD_CHECK_BELOW_MIN"
  | "SCORECARD_CHECK_MISSING"
  | "SCORECARD_CHECK_INCONCLUSIVE";

const VIOLATION_CODES: readonly string[] = [
  "SCORECARD_MISSING",
  "SCORECARD_REPO_MISMATCH",
  "SCORECARD_STALE",
  "SCORECARD_FUTURE_DATED",
  "SCORECARD_AGGREGATE_BELOW_MIN",
  "SCORECARD_CHECK_BELOW_MIN",
  "SCORECARD_CHECK_MISSING",
  "SCORECARD_CHECK_INCONCLUSIVE",
];

export interface ScorecardWaiver {
  packageName: string;
  /** The exact violation this waiver covers. */
  violation: ScorecardViolationCode;
  /** Required for check-level violations; rejected otherwise. */
  check?: string;
  justification: string;
  author: string;
  /** ISO timestamp after which the waiver must be re-made. */
  expiresAt: string;
}

export interface ScorecardPolicy {
  /** Minimum aggregate score. Default 6. */
  minAggregate?: number;
  /**
   * Per-check minimums. When supplied, this replaces the defaults
   * entirely (an empty object means no check minimums).
   */
  checkMinimums?: Record<string, number>;
  /** Days a scorecard may age before it is stale. Default 90. */
  maxAgeDays?: number;
  /** Gate packages with no supplied scorecard. Default true. */
  requireCoverage?: boolean;
  /** How a -1 on a minimum-bearing check is treated. Default "fail". */
  inconclusive?: "fail" | "warn";
  waivers?: ScorecardWaiver[];
}

export const DEFAULT_SCORECARD_POLICY: Required<
  Omit<ScorecardPolicy, "waivers">
> & { waivers: ScorecardWaiver[] } = {
  minAggregate: 6,
  // A dangerous workflow is a direct supply-chain execution risk, a
  // Vulnerabilities score of 0 means known vulnerabilities are present,
  // and Maintained 0 means the project looks abandoned. Everything
  // else is left to the aggregate unless the caller pins it.
  checkMinimums: {
    "Dangerous-Workflow": 10,
    Vulnerabilities: 1,
    Maintained: 1,
  },
  maxAgeDays: 90,
  requireCoverage: true,
  inconclusive: "fail",
  waivers: [],
};

export interface ScorecardPackageInput {
  name: string;
  version?: string;
  direct?: boolean;
  /** Declared source repository, used for identity matching. */
  repository?: string;
}

export interface ScorecardViolation {
  code: ScorecardViolationCode;
  check?: string;
  message: string;
  /** True when a current waiver covers this violation. */
  waived: boolean;
  waivedBy?: string;
}

export interface ScorecardVerdict {
  packageName: string;
  version?: string;
  direct: boolean;
  status: "pass" | "fail" | "waived" | "missing";
  /** True when this package still counts against the gate. */
  gating: boolean;
  aggregate?: number;
  repoName?: string;
  date?: string;
  ageDays?: number;
  violations: ScorecardViolation[];
  warnings: string[];
  /** Checks Scorecard could not determine (-1), named, not hidden. */
  inconclusiveChecks: string[];
}

export interface ScorecardGateResult {
  verdicts: ScorecardVerdict[];
  counts: {
    total: number;
    pass: number;
    fail: number;
    waived: number;
    missing: number;
    gating: number;
  };
  /** Entries naming a package that was not evaluated: prune or fix. */
  orphanEntries: ScorecardEntry[];
}

export interface ScorecardFile {
  policy: ScorecardPolicy;
  entries: ScorecardEntry[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`scorecard: ${message}`);
}

function parseIsoDate(value: unknown, where: string): string {
  if (typeof value !== "string" || value.length === 0) {
    fail(`${where} must be an ISO date string`);
  }
  if (Number.isNaN(Date.parse(value as string))) {
    fail(`${where} is not a parseable date: ${JSON.stringify(value)}`);
  }
  return value as string;
}

/**
 * Normalize a repository reference for identity comparison:
 * "git+https://github.com/Org/Repo.git", "git@github.com:org/repo",
 * "github.com/org/repo" and "org/repo" all become "org/repo".
 * Non-GitHub hosts keep their host so they cannot collide with a
 * GitHub slug of the same shape.
 */
export function normalizeRepoRef(ref: string): string {
  let value = ref.trim().toLowerCase();
  value = value.replace(/^git\+/, "");
  const scp = value.match(/^[^@/]+@([^:/]+):(.+)$/);
  if (scp) value = `${scp[1]}/${scp[2]}`;
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.replace(/\.git$/, "").replace(/\/+$/, "");
  if (value.startsWith("github.com/")) value = value.slice("github.com/".length);
  return value;
}

export function parseScorecard(raw: unknown, where = "scorecard"): Scorecard {
  if (!isRecord(raw)) fail(`${where} must be an object`);
  const repo = raw["repo"];
  if (!isRecord(repo) || typeof repo["name"] !== "string" || repo["name"].length === 0) {
    fail(`${where}.repo.name must be a non-empty string`);
  }
  const date = parseIsoDate(raw["date"], `${where}.date`);
  const score = raw["score"];
  if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 10) {
    fail(`${where}.score must be a number between 0 and 10`);
  }
  const rawChecks = raw["checks"];
  if (!Array.isArray(rawChecks) || rawChecks.length === 0) {
    fail(`${where}.checks must be a non-empty array`);
  }
  const seen = new Set<string>();
  const checks: ScorecardCheck[] = rawChecks.map((entry, i) => {
    const at = `${where}.checks[${i}]`;
    if (!isRecord(entry)) fail(`${at} must be an object`);
    const name = entry["name"];
    if (typeof name !== "string" || name.length === 0) fail(`${at}.name must be a non-empty string`);
    if (seen.has(name as string)) fail(`${where} repeats check ${JSON.stringify(name)}`);
    seen.add(name as string);
    const checkScore = entry["score"];
    if (
      typeof checkScore !== "number" ||
      !Number.isInteger(checkScore) ||
      checkScore < -1 ||
      checkScore > 10
    ) {
      fail(`${at}.score must be an integer between -1 and 10`);
    }
    const check: ScorecardCheck = { name: name as string, score: checkScore as number };
    if (typeof entry["reason"] === "string") check.reason = entry["reason"];
    if (Array.isArray(entry["details"])) {
      check.details = entry["details"].filter((d): d is string => typeof d === "string");
    }
    return check;
  });
  const card: Scorecard = {
    repoName: repo["name"] as string,
    date,
    score: score as number,
    checks,
  };
  if (typeof repo["commit"] === "string") card.repoCommit = repo["commit"];
  const meta = raw["scorecard"];
  if (isRecord(meta) && typeof meta["version"] === "string") {
    card.scorecardVersion = meta["version"];
  }
  return card;
}

function parseWaiver(raw: unknown, where: string): ScorecardWaiver {
  if (!isRecord(raw)) fail(`${where} must be an object`);
  const packageName = raw["package"] ?? raw["packageName"];
  if (typeof packageName !== "string" || packageName.length === 0) {
    fail(`${where}.package must be a non-empty string`);
  }
  const violation = raw["violation"];
  if (typeof violation !== "string" || !VIOLATION_CODES.includes(violation)) {
    fail(`${where}.violation must be one of ${VIOLATION_CODES.join(", ")}`);
  }
  const checkLevel = (violation as string).startsWith("SCORECARD_CHECK_");
  const check = raw["check"];
  if (checkLevel && (typeof check !== "string" || check.length === 0)) {
    fail(`${where}.check is required for ${violation} waivers`);
  }
  if (!checkLevel && check !== undefined) {
    fail(`${where}.check is only allowed for check-level violations`);
  }
  for (const field of ["justification", "author"] as const) {
    if (typeof raw[field] !== "string" || (raw[field] as string).trim().length === 0) {
      fail(`${where}.${field} must be a non-empty string; an unjustified waiver is not a waiver`);
    }
  }
  const expiresAt = parseIsoDate(raw["expiresAt"], `${where}.expiresAt`);
  const waiver: ScorecardWaiver = {
    packageName: packageName as string,
    violation: violation as ScorecardViolationCode,
    justification: raw["justification"] as string,
    author: raw["author"] as string,
    expiresAt,
  };
  if (typeof check === "string") waiver.check = check;
  return waiver;
}

export function parseScorecardPolicy(raw: unknown, where = "policy"): ScorecardPolicy {
  if (raw === undefined) return {};
  if (!isRecord(raw)) fail(`${where} must be an object`);
  const policy: ScorecardPolicy = {};
  if (raw["minAggregate"] !== undefined) {
    const v = raw["minAggregate"];
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 10) {
      fail(`${where}.minAggregate must be a number between 0 and 10`);
    }
    policy.minAggregate = v;
  }
  if (raw["checkMinimums"] !== undefined) {
    if (!isRecord(raw["checkMinimums"])) fail(`${where}.checkMinimums must be an object`);
    const minimums: Record<string, number> = {};
    for (const [name, v] of Object.entries(raw["checkMinimums"])) {
      if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 10) {
        fail(`${where}.checkMinimums[${JSON.stringify(name)}] must be an integer between 0 and 10`);
      }
      minimums[name] = v;
    }
    policy.checkMinimums = minimums;
  }
  if (raw["maxAgeDays"] !== undefined) {
    const v = raw["maxAgeDays"];
    if (typeof v !== "number" || !Number.isFinite(v) || v <= 0) {
      fail(`${where}.maxAgeDays must be a positive number`);
    }
    policy.maxAgeDays = v;
  }
  if (raw["requireCoverage"] !== undefined) {
    if (typeof raw["requireCoverage"] !== "boolean") fail(`${where}.requireCoverage must be a boolean`);
    policy.requireCoverage = raw["requireCoverage"];
  }
  if (raw["inconclusive"] !== undefined) {
    if (raw["inconclusive"] !== "fail" && raw["inconclusive"] !== "warn") {
      fail(`${where}.inconclusive must be "fail" or "warn"`);
    }
    policy.inconclusive = raw["inconclusive"];
  }
  if (raw["waivers"] !== undefined) {
    if (!Array.isArray(raw["waivers"])) fail(`${where}.waivers must be an array`);
    policy.waivers = raw["waivers"].map((w, i) => parseWaiver(w, `${where}.waivers[${i}]`));
  }
  return policy;
}

function parseEntry(raw: unknown, where: string): ScorecardEntry {
  if (!isRecord(raw)) fail(`${where} must be an object`);
  const packageName = raw["package"] ?? raw["packageName"];
  if (typeof packageName !== "string" || packageName.length === 0) {
    fail(`${where}.package must be a non-empty string`);
  }
  const entry: ScorecardEntry = {
    packageName: packageName as string,
    scorecard: parseScorecard(raw["scorecard"], `${where}.scorecard`),
  };
  const expected = raw["expectedRepo"] ?? raw["repository"];
  if (expected !== undefined) {
    if (typeof expected !== "string" || expected.length === 0) {
      fail(`${where}.expectedRepo must be a non-empty string`);
    }
    entry.expectedRepo = expected;
  }
  return entry;
}

/**
 * Parse a caller-supplied scorecards file. Accepted shapes:
 * - { policy?: {...}, scorecards: [{ package, expectedRepo?, scorecard }] }
 * - [{ package, expectedRepo?, scorecard }, ...]
 * - { "<package>": <scorecard>, ... }  (no policy, no expected repo)
 * Anything else fails closed with a named TypeError.
 */
export function parseScorecardFile(raw: unknown): ScorecardFile {
  if (Array.isArray(raw)) {
    return { policy: {}, entries: raw.map((e, i) => parseEntry(e, `scorecards[${i}]`)) };
  }
  if (!isRecord(raw)) fail("file must be an object or an array of entries");
  if (Array.isArray(raw["scorecards"])) {
    return {
      policy: parseScorecardPolicy(raw["policy"]),
      entries: (raw["scorecards"] as unknown[]).map((e, i) => parseEntry(e, `scorecards[${i}]`)),
    };
  }
  const entries = Object.entries(raw).map(([packageName, card]) => ({
    packageName,
    scorecard: parseScorecard(card, `scorecards[${JSON.stringify(packageName)}]`),
  }));
  if (entries.length === 0) fail("file contains no scorecards");
  return { policy: {}, entries };
}

const DAY_MS = 86_400_000;

function applyWaivers(
  pkgName: string,
  violations: ScorecardViolation[],
  warnings: string[],
  waivers: readonly ScorecardWaiver[],
  now: Date,
): void {
  for (const violation of violations) {
    const waiver = waivers.find(
      (w) =>
        w.packageName === pkgName &&
        w.violation === violation.code &&
        (w.check ?? undefined) === (violation.check ?? undefined),
    );
    if (waiver === undefined) continue;
    if (Date.parse(waiver.expiresAt) > now.getTime()) {
      violation.waived = true;
      violation.waivedBy = waiver.author;
    } else {
      warnings.push(
        `waiver for ${violation.code}${violation.check ? `/${violation.check}` : ""} by ` +
          `${waiver.author} expired at ${waiver.expiresAt}; the violation gates again`,
      );
    }
  }
}

export function evaluateScorecards(
  packages: readonly ScorecardPackageInput[],
  entries: readonly ScorecardEntry[],
  policy: ScorecardPolicy = {},
  options: { now?: Date } = {},
): ScorecardGateResult {
  const now = options.now ?? new Date();
  const minAggregate = policy.minAggregate ?? DEFAULT_SCORECARD_POLICY.minAggregate;
  const checkMinimums = policy.checkMinimums ?? DEFAULT_SCORECARD_POLICY.checkMinimums;
  const maxAgeDays = policy.maxAgeDays ?? DEFAULT_SCORECARD_POLICY.maxAgeDays;
  const requireCoverage = policy.requireCoverage ?? DEFAULT_SCORECARD_POLICY.requireCoverage;
  const inconclusive = policy.inconclusive ?? DEFAULT_SCORECARD_POLICY.inconclusive;
  const waivers = policy.waivers ?? [];

  // Newest scorecard per package governs; two cards from the same
  // instant that disagree are a data conflict, not a coin flip.
  const byPackage = new Map<string, ScorecardEntry>();
  for (const entry of entries) {
    const prior = byPackage.get(entry.packageName);
    if (prior === undefined) {
      byPackage.set(entry.packageName, entry);
      continue;
    }
    const priorTime = Date.parse(prior.scorecard.date);
    const time = Date.parse(entry.scorecard.date);
    if (time > priorTime) byPackage.set(entry.packageName, entry);
    else if (
      time === priorTime &&
      (entry.scorecard.score !== prior.scorecard.score ||
        normalizeRepoRef(entry.scorecard.repoName) !== normalizeRepoRef(prior.scorecard.repoName))
    ) {
      fail(
        `conflicting scorecards for ${entry.packageName} dated ${entry.scorecard.date}: ` +
          `${prior.scorecard.repoName} scored ${prior.scorecard.score}, ` +
          `${entry.scorecard.repoName} scored ${entry.scorecard.score}`,
      );
    }
  }

  const evaluated = new Set(packages.map((p) => p.name));
  const orphanEntries = entries.filter((e) => !evaluated.has(e.packageName));

  const verdicts: ScorecardVerdict[] = packages.map((pkg) => {
    const violations: ScorecardViolation[] = [];
    const warnings: string[] = [];
    const entry = byPackage.get(pkg.name);
    const add = (code: ScorecardViolationCode, message: string, check?: string) => {
      const violation: ScorecardViolation = { code, message, waived: false };
      if (check !== undefined) violation.check = check;
      violations.push(violation);
    };

    if (entry === undefined) {
      if (requireCoverage) {
        add("SCORECARD_MISSING", `no scorecard supplied for ${pkg.name}; absence of evidence gates`);
      } else {
        warnings.push(`no scorecard supplied for ${pkg.name} (coverage not required)`);
      }
      applyWaivers(pkg.name, violations, warnings, waivers, now);
      return finish(pkg, violations, warnings, [], "missing");
    }

    const card = entry.scorecard;
    const expected = entry.expectedRepo ?? pkg.repository;
    if (expected !== undefined && normalizeRepoRef(expected) !== normalizeRepoRef(card.repoName)) {
      add(
        "SCORECARD_REPO_MISMATCH",
        `scorecard is for ${card.repoName}, but ${pkg.name} is expected from ${expected}; ` +
          `another repository's score does not count`,
      );
    }

    const ageMs = now.getTime() - Date.parse(card.date);
    const ageDays = Math.floor(ageMs / DAY_MS);
    if (ageMs < 0) {
      add("SCORECARD_FUTURE_DATED", `scorecard dated ${card.date} is in the future`);
    } else if (ageMs > maxAgeDays * DAY_MS) {
      add(
        "SCORECARD_STALE",
        `scorecard dated ${card.date} is ${ageDays} day(s) old, over the ${maxAgeDays}-day budget`,
      );
    }

    if (card.score < minAggregate) {
      add(
        "SCORECARD_AGGREGATE_BELOW_MIN",
        `aggregate score ${card.score} is below the minimum ${minAggregate} (${card.repoName})`,
      );
    }

    const byCheck = new Map(card.checks.map((c) => [c.name, c]));
    const inconclusiveChecks = card.checks.filter((c) => c.score === -1).map((c) => c.name);
    for (const check of card.checks) {
      if (!SCORECARD_CHECKS.includes(check.name)) {
        warnings.push(`unknown check ${JSON.stringify(check.name)} ignored (newer Scorecard?)`);
      }
    }
    for (const [name, minimum] of Object.entries(checkMinimums)) {
      const check = byCheck.get(name);
      if (check === undefined) {
        add(
          "SCORECARD_CHECK_MISSING",
          `check ${name} has a policy minimum of ${minimum} but is absent from the scorecard`,
          name,
        );
      } else if (check.score === -1) {
        if (inconclusive === "fail") {
          add(
            "SCORECARD_CHECK_INCONCLUSIVE",
            `check ${name} is inconclusive (-1) against a policy minimum of ${minimum}; ` +
              `unknown does not pass`,
            name,
          );
        } else {
          warnings.push(`check ${name} is inconclusive (-1) against a policy minimum of ${minimum}`);
        }
      } else if (check.score < minimum) {
        add(
          "SCORECARD_CHECK_BELOW_MIN",
          `check ${name} scored ${check.score}, below the policy minimum ${minimum}` +
            (check.reason ? ` — ${check.reason}` : ""),
          name,
        );
      }
    }

    applyWaivers(pkg.name, violations, warnings, waivers, now);

    const verdict = finish(pkg, violations, warnings, inconclusiveChecks, "pass");
    verdict.aggregate = card.score;
    verdict.repoName = card.repoName;
    verdict.date = card.date;
    verdict.ageDays = ageDays;
    return verdict;
  });

  const counts = {
    total: verdicts.length,
    pass: verdicts.filter((v) => v.status === "pass").length,
    fail: verdicts.filter((v) => v.status === "fail").length,
    waived: verdicts.filter((v) => v.status === "waived").length,
    missing: verdicts.filter((v) => v.status === "missing").length,
    gating: verdicts.filter((v) => v.gating).length,
  };
  return { verdicts, counts, orphanEntries };
}

function finish(
  pkg: ScorecardPackageInput,
  violations: ScorecardViolation[],
  warnings: string[],
  inconclusiveChecks: string[],
  presentStatus: "pass" | "missing",
): ScorecardVerdict {
  const gating = violations.some((v) => !v.waived);
  const status: ScorecardVerdict["status"] = gating
    ? presentStatus === "missing"
      ? "missing"
      : "fail"
    : violations.length > 0
      ? "waived"
      : presentStatus;
  const verdict: ScorecardVerdict = {
    packageName: pkg.name,
    direct: pkg.direct ?? false,
    status,
    gating,
    violations,
    warnings,
    inconclusiveChecks,
  };
  if (pkg.version !== undefined) verdict.version = pkg.version;
  return verdict;
}

export function exitCodeForScorecardGate(result: ScorecardGateResult): number {
  return result.counts.gating > 0 ? 1 : 0;
}

export function renderScorecardGate(result: ScorecardGateResult): string {
  const c = result.counts;
  const lines = [
    `scorecard gate: ${c.total} package(s) evaluated, ${c.pass} pass, ${c.fail} fail, ` +
      `${c.waived} waived, ${c.missing} missing, ${c.gating} gating`,
  ];
  for (const verdict of result.verdicts) {
    const label = verdict.version
      ? `${verdict.packageName}@${verdict.version}`
      : verdict.packageName;
    const evidence =
      verdict.aggregate !== undefined
        ? ` — aggregate ${verdict.aggregate} (${verdict.repoName}, ${verdict.date}, ${verdict.ageDays} day(s) old)`
        : "";
    lines.push(`[${verdict.status.toUpperCase()}] ${label}${evidence}`);
    for (const violation of verdict.violations) {
      lines.push(
        `    ${violation.waived ? "waived" : "gating"} ${violation.code}` +
          `${violation.check ? `/${violation.check}` : ""}: ${violation.message}` +
          `${violation.waivedBy ? ` (waived by ${violation.waivedBy})` : ""}`,
      );
    }
    for (const warning of verdict.warnings) lines.push(`    warning: ${warning}`);
    if (verdict.inconclusiveChecks.length > 0) {
      lines.push(`    inconclusive checks: ${verdict.inconclusiveChecks.join(", ")}`);
    }
  }
  for (const orphan of result.orphanEntries) {
    lines.push(
      `    orphan scorecard for ${orphan.packageName} (${orphan.scorecard.repoName}) ` +
        `matches no evaluated package`,
    );
  }
  return lines.join("\n");
}
