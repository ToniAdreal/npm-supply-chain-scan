/**
 * Minimal upgrade remediation plan.
 *
 * Per-finding remediation (paths.ts) names one action per finding, so a
 * tree where one direct dependency pulls in three vulnerable packages
 * reads as three separate chores, and two advisories against one direct
 * dependency read as two different upgrade targets. This module collapses
 * advisory findings into the smallest ordered set of actions a maintainer
 * actually takes:
 *
 * - findings sharing one direct ancestor merge into a single step for
 *   that ancestor, listing every transitive package that must reach its
 *   fixed version;
 * - a direct dependency with several advisories gets one target: the
 *   smallest version that satisfies every advisory's fixed version
 *   (each fixed version is a lower bound, so that is their maximum);
 * - a vulnerable copy reachable through two or more direct ancestors
 *   cannot be cleared by upgrading one ancestor, so it becomes a named
 *   override step (one `overrides` pin) instead of two ancestor steps
 *   that would each leave the other path vulnerable;
 * - findings no upgrade can clear are named unresolvable with a reason
 *   (no fixed version declared, orphan lock entry, package absent from
 *   the lockfile, or a fixed version that is not above the locked one)
 *   rather than being silently dropped from the plan.
 *
 * Steps are ordered safest-first: non-breaking before breaking, then by
 * findings eliminated (descending), then by subject name, so the plan
 * is deterministic. Breaking is judged from the locked version to the
 * required version with semver rules, including the 0.x rule that a
 * minor bump may break.
 *
 * Honest boundary: the plan is computed from the lockfile graph and the
 * supplied advisory fixed versions only. It does not query a registry,
 * so it cannot name which ancestor release pulls a fixed transitive
 * version, and it does not edit package.json or the lockfile. An
 * ancestor step says "upgrade to a release that pulls X >= fixed", the
 * same caveat per-finding remediation carries.
 */

import { compareVersions, parseVersion, type AdvisoryMatch } from "./osv.js";
import {
  buildDependencyGraph,
  explainDependencyPaths,
  explanationForPackage,
  type PathStep,
} from "./paths.js";

/** One advisory finding to plan for; see upgradeFindingsFromMatches. */
export interface UpgradeFindingInput {
  packageName: string;
  /** Locked version; taken from the lockfile copy when omitted. */
  version?: string;
  advisoryId?: string;
  /** First fixed version from the advisory; absent = no fix declared. */
  fixedVersion?: string;
  severity?: "high" | "medium" | "low";
  /**
   * Baseline fingerprint of the corresponding scan finding. Required
   * on every finding when `onlyNew` planning is requested, so existing
   * (baseline-accepted) findings can be told apart from new ones.
   */
  fingerprint?: string;
}

export type BreakingLevel = "major" | "minor" | "patch" | "prerelease" | "none";

const LEVEL_RANK: Record<BreakingLevel, number> = {
  none: 0,
  prerelease: 1,
  patch: 2,
  minor: 3,
  major: 4,
};

/**
 * Semver distance from `from` to `to`. A major bump is breaking; under
 * 0.x a minor bump is breaking too (semver reserves the left-most
 * non-zero component for breaking changes). Moving from a prerelease
 * to its release is `prerelease`, not breaking. Unparseable versions
 * throw: guessing a breaking level would misorder the plan.
 */
export function breakingLevelBetween(from: string, to: string): BreakingLevel {
  const a = parseVersion(from);
  const b = parseVersion(to);
  if (a === null || b === null) {
    throw new TypeError(
      `npm-supply-chain-scan: cannot judge breaking level between unparseable versions "${from}" and "${to}"`,
    );
  }
  const [aMajor = 0, aMinor = 0, aPatch = 0] = a.core;
  const [bMajor = 0, bMinor = 0, bPatch = 0] = b.core;
  if (bMajor !== aMajor) return "major";
  if (bMinor !== aMinor) return aMajor === 0 ? "major" : "minor";
  if (bPatch !== aPatch) return aMajor === 0 && aMinor === 0 ? "major" : "patch";
  if (compareVersions(from, to) !== 0) return "prerelease";
  return "none";
}

/** What one vulnerable package copy must reach, merged across advisories. */
export interface UpgradeRequirement {
  packageName: string;
  lockedVersion?: string;
  advisoryIds: string[];
  /** Every advisory fixed version for this copy, sorted ascending. */
  fixedVersions: string[];
  /**
   * Smallest version satisfying every fixed version: each fixed
   * version is a lower bound ("upgrade to X or later"), so the
   * minimum that clears all of them is their maximum.
   */
  requiredVersion: string;
  breakingLevel: BreakingLevel;
  breaking: boolean;
}

export type UpgradeStepKind = "upgrade-direct" | "upgrade-ancestor" | "override";

export interface UpgradeStep {
  kind: UpgradeStepKind;
  /**
   * The package the maintainer acts on: the direct dependency to
   * upgrade, or (for `override`) the vulnerable package to pin.
   */
  subject: PathStep;
  /**
   * Upgrade target, present only when the subject itself is vulnerable
   * (its requirement's requiredVersion). For an ancestor step the
   * target release is the one that pulls the fixed transitive
   * versions, which lockfile data alone cannot name.
   */
  targetVersion?: string;
  requirements: UpgradeRequirement[];
  advisoryIds: string[];
  /** Input findings this step clears. */
  findingsEliminated: number;
  /** Highest breaking level across the step's requirements. */
  breakingLevel: BreakingLevel;
  breaking: boolean;
  /** One-line instruction, with the ancestor caveat where it applies. */
  action: string;
}

export type UnresolvableReason =
  | "no-fixed-version"
  | "orphan"
  | "not-in-lockfile"
  | "fixed-version-not-above-locked";

export interface UnresolvableFinding {
  packageName: string;
  version?: string;
  advisoryId?: string;
  reason: UnresolvableReason;
  detail: string;
}

export interface UpgradePlan {
  steps: UpgradeStep[];
  unresolvable: UnresolvableFinding[];
  summary: {
    /** De-duplicated input findings considered (after onlyNew filtering). */
    findings: number;
    plannedFindings: number;
    unresolvableFindings: number;
    /** Findings skipped as baseline-existing under `onlyNew`. */
    skippedExisting: number;
    steps: number;
    breakingSteps: number;
  };
}

export interface UpgradePlanInput {
  lockfile: unknown;
  packageJson?: unknown;
  findings: readonly UpgradeFindingInput[];
}

export interface UpgradePlanOptions {
  /**
   * Plan only findings whose fingerprint is in `newFingerprints`
   * (e.g. a baseline diff's new findings). Requires `newFingerprints`
   * and a fingerprint on every finding; both fail closed when missing,
   * because silently planning everything would mislabel accepted risk
   * as new work.
   */
  onlyNew?: boolean;
  newFingerprints?: ReadonlySet<string> | readonly string[];
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

/** Map OSV advisory matches to planner findings, preserving fixed versions. */
export function upgradeFindingsFromMatches(
  matches: readonly AdvisoryMatch[],
): UpgradeFindingInput[] {
  return matches.map((m) => {
    const finding: UpgradeFindingInput = {
      packageName: m.packageName,
      version: m.version,
      advisoryId: m.advisoryId,
      severity: m.severity,
    };
    if (m.fixedVersion !== undefined) finding.fixedVersion = m.fixedVersion;
    return finding;
  });
}

interface MutableRequirement {
  packageName: string;
  lockedVersion?: string;
  advisoryIds: Set<string>;
  fixedVersions: Set<string>;
  findings: number;
}

interface MutableStep {
  kind: UpgradeStepKind;
  subject: PathStep;
  requirements: Map<string, MutableRequirement>;
  findings: number;
}

function stepLabel(step: PathStep): string {
  return step.version ? `${step.name}@${step.version}` : step.name;
}

/**
 * Build the minimal ordered upgrade plan for a set of advisory
 * findings against a lockfile. See the module header for the merging,
 * override, unresolvable, and ordering rules.
 */
export function planUpgrades(
  input: UpgradePlanInput,
  options: UpgradePlanOptions = {},
): UpgradePlan {
  if (!Array.isArray(input.findings)) fail("upgrade plan findings must be an array");
  const onlyNew = options.onlyNew ?? false;
  let newFingerprints: ReadonlySet<string> | undefined;
  if (onlyNew) {
    if (options.newFingerprints === undefined) {
      fail("onlyNew upgrade planning requires newFingerprints (e.g. from a baseline diff)");
    }
    newFingerprints = new Set(options.newFingerprints);
  }

  // Validate and de-duplicate: the same advisory against the same copy
  // reported twice is one finding, not two eliminations.
  const seen = new Set<string>();
  const findings: UpgradeFindingInput[] = [];
  for (const [i, f] of input.findings.entries()) {
    if (typeof f?.packageName !== "string" || f.packageName.length === 0) {
      fail(`upgrade finding at index ${i} has no packageName`);
    }
    if (f.fixedVersion !== undefined && parseVersion(f.fixedVersion) === null) {
      fail(`upgrade finding for ${f.packageName} has unparseable fixedVersion "${f.fixedVersion}"`);
    }
    if (f.version !== undefined && parseVersion(f.version) === null) {
      fail(`upgrade finding for ${f.packageName} has unparseable version "${f.version}"`);
    }
    const key = `${f.packageName}\0${f.version ?? ""}\0${f.advisoryId ?? ""}\0${f.fixedVersion ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(f);
  }

  let skippedExisting = 0;
  const considered: UpgradeFindingInput[] = [];
  for (const f of findings) {
    if (!onlyNew) {
      considered.push(f);
      continue;
    }
    if (f.fingerprint === undefined) {
      fail(
        `onlyNew upgrade planning needs a fingerprint on every finding; ${f.packageName} has none`,
      );
    }
    if (newFingerprints?.has(f.fingerprint)) considered.push(f);
    else skippedExisting += 1;
  }

  const explanations = explainDependencyPaths(input.lockfile, input.packageJson);
  const graph = buildDependencyGraph(input.lockfile, input.packageJson);

  // Every direct ancestor that can reach each locked copy. The
  // shortest-path explanation names one ancestor; a copy reachable
  // through several needs all of them upgraded, which is exactly when
  // a single override pin is the minimal action.
  const ancestorsOf = new Map<string, string[]>();
  for (const directPath of graph.edges.get("") ?? []) {
    const visited = new Set<string>();
    const stack = [directPath];
    while (stack.length > 0) {
      const at = stack.pop() as string;
      if (visited.has(at)) continue;
      visited.add(at);
      for (const next of graph.edges.get(at) ?? []) stack.push(next);
    }
    for (const lockPath of visited) {
      const list = ancestorsOf.get(lockPath) ?? [];
      list.push(directPath);
      ancestorsOf.set(lockPath, list);
    }
  }

  const stepsByKey = new Map<string, MutableStep>();
  const unresolvable: UnresolvableFinding[] = [];

  const addToStep = (
    key: string,
    kind: UpgradeStepKind,
    subject: PathStep,
    finding: UpgradeFindingInput,
    lockedVersion: string | undefined,
  ): void => {
    let step = stepsByKey.get(key);
    if (step === undefined) {
      step = { kind, subject, requirements: new Map(), findings: 0 };
      stepsByKey.set(key, step);
    } else if (kind === "upgrade-direct") {
      // The ancestor is itself vulnerable: one upgrade of it clears
      // both its own advisories and the transitive ones it pulls in.
      step.kind = "upgrade-direct";
    }
    step.findings += 1;
    const reqKey = `${finding.packageName}\0${lockedVersion ?? ""}`;
    let req = step.requirements.get(reqKey);
    if (req === undefined) {
      req = {
        packageName: finding.packageName,
        advisoryIds: new Set(),
        fixedVersions: new Set(),
        findings: 0,
      };
      if (lockedVersion !== undefined) req.lockedVersion = lockedVersion;
      step.requirements.set(reqKey, req);
    }
    req.findings += 1;
    if (finding.advisoryId !== undefined) req.advisoryIds.add(finding.advisoryId);
    if (finding.fixedVersion !== undefined) req.fixedVersions.add(finding.fixedVersion);
  };

  for (const finding of considered) {
    const explanation = explanationForPackage(explanations, finding.packageName, finding.version);
    const lockedVersion = finding.version ?? explanation?.version;
    const base: UnresolvableFinding = {
      packageName: finding.packageName,
      reason: "not-in-lockfile",
      detail: "",
    };
    if (lockedVersion !== undefined) base.version = lockedVersion;
    if (finding.advisoryId !== undefined) base.advisoryId = finding.advisoryId;

    if (explanation === undefined) {
      unresolvable.push({
        ...base,
        reason: "not-in-lockfile",
        detail: `${finding.packageName} is not in the lockfile graph; no upgrade target can be named`,
      });
      continue;
    }
    if (finding.fixedVersion === undefined) {
      unresolvable.push({
        ...base,
        reason: "no-fixed-version",
        detail:
          `no fixed version is declared for ${finding.packageName}` +
          `${lockedVersion ? `@${lockedVersion}` : ""}; remove or replace it, or wait for a fix — ` +
          `an override pin needs a fixed version to pin to`,
      });
      continue;
    }
    if (
      lockedVersion !== undefined &&
      compareVersions(finding.fixedVersion, lockedVersion) <= 0
    ) {
      unresolvable.push({
        ...base,
        reason: "fixed-version-not-above-locked",
        detail:
          `fixed version ${finding.fixedVersion} is not above locked ${lockedVersion}; ` +
          `the advisory data and the lockfile disagree, so no upgrade clears this finding`,
      });
      continue;
    }
    if (explanation.orphan) {
      unresolvable.push({
        ...base,
        reason: "orphan",
        detail:
          `${finding.packageName} is not reachable from the root dependency declarations ` +
          `(orphan lock entry); prune the lockfile (reinstall) or declare it directly`,
      });
      continue;
    }

    const ancestors = ancestorsOf.get(explanation.lockPath) ?? [];
    if (explanation.direct) {
      const subject: PathStep = { name: explanation.packageName };
      if (explanation.version !== undefined) subject.version = explanation.version;
      addToStep(`step\0${explanation.lockPath}`, "upgrade-direct", subject, finding, lockedVersion);
    } else if (ancestors.length >= 2) {
      // Upgrading any one ancestor leaves the other paths vulnerable;
      // one override pin is the minimal clearing action.
      const subject: PathStep = { name: finding.packageName };
      if (lockedVersion !== undefined) subject.version = lockedVersion;
      addToStep(`override\0${finding.packageName}`, "override", subject, finding, lockedVersion);
    } else {
      const ancestorPath = ancestors[0];
      const ancestorNode = ancestorPath !== undefined ? graph.nodes.get(ancestorPath) : undefined;
      const subject: PathStep = ancestorNode
        ? { name: ancestorNode.name, ...(ancestorNode.version ? { version: ancestorNode.version } : {}) }
        : (explanation.directAncestor ?? { name: finding.packageName });
      addToStep(
        `step\0${ancestorPath ?? subject.name}`,
        "upgrade-ancestor",
        subject,
        finding,
        lockedVersion,
      );
    }
  }

  const steps: UpgradeStep[] = [...stepsByKey.values()].map((mutable) => {
    const requirements: UpgradeRequirement[] = [...mutable.requirements.values()]
      .map((req) => {
        const fixedVersions = [...req.fixedVersions].sort(compareVersions);
        // Minimal version satisfying every lower bound = their maximum.
        const requiredVersion = fixedVersions[fixedVersions.length - 1] as string;
        const breakingLevel = req.lockedVersion !== undefined
          ? breakingLevelBetween(req.lockedVersion, requiredVersion)
          : "none";
        const requirement: UpgradeRequirement = {
          packageName: req.packageName,
          advisoryIds: [...req.advisoryIds].sort(),
          fixedVersions,
          requiredVersion,
          breakingLevel,
          breaking: breakingLevel === "major",
        };
        if (req.lockedVersion !== undefined) requirement.lockedVersion = req.lockedVersion;
        return requirement;
      })
      .sort((a, b) =>
        a.packageName.localeCompare(b.packageName) ||
        (a.lockedVersion ?? "").localeCompare(b.lockedVersion ?? ""),
      );
    const breakingLevel = requirements.reduce<BreakingLevel>(
      (worst, req) => (LEVEL_RANK[req.breakingLevel] > LEVEL_RANK[worst] ? req.breakingLevel : worst),
      "none",
    );
    const ownRequirement = requirements.find((r) => r.packageName === mutable.subject.name);
    const step: UpgradeStep = {
      kind: mutable.kind,
      subject: mutable.subject,
      requirements,
      advisoryIds: [...new Set(requirements.flatMap((r) => r.advisoryIds))].sort(),
      findingsEliminated: mutable.findings,
      breakingLevel,
      breaking: breakingLevel === "major",
      action: "",
    };
    if (mutable.kind === "upgrade-direct" && ownRequirement !== undefined) {
      step.targetVersion = ownRequirement.requiredVersion;
      step.action =
        `upgrade direct dependency ${stepLabel(mutable.subject)} to ` +
        `${ownRequirement.requiredVersion} or later`;
    } else if (mutable.kind === "override" && ownRequirement !== undefined) {
      // Several locked copies of the pinned package merge here; the pin
      // must satisfy every copy's requirement, so take their maximum.
      const pinTarget = requirements
        .filter((r) => r.packageName === mutable.subject.name)
        .map((r) => r.requiredVersion)
        .sort(compareVersions)
        .at(-1) as string;
      step.targetVersion = pinTarget;
      step.action =
        `pin ${mutable.subject.name} to ${pinTarget} or later with an ` +
        `override (reachable through multiple direct dependencies, so no single ancestor ` +
        `upgrade clears it)`;
    } else {
      const pulls = requirements
        .map((r) => `${r.packageName} ${r.requiredVersion} or later`)
        .join(", ");
      step.action =
        `upgrade direct dependency ${stepLabel(mutable.subject)} to a release that pulls ` +
        `${pulls}, or pin the transitive package(s) with an override`;
    }
    return step;
  });

  // Safest first, then most findings eliminated, then name: a
  // deterministic order a maintainer can work top-down.
  steps.sort((a, b) =>
    Number(a.breaking) - Number(b.breaking) ||
    b.findingsEliminated - a.findingsEliminated ||
    a.subject.name.localeCompare(b.subject.name) ||
    a.kind.localeCompare(b.kind),
  );
  unresolvable.sort((a, b) =>
    a.packageName.localeCompare(b.packageName) ||
    (a.advisoryId ?? "").localeCompare(b.advisoryId ?? "") ||
    a.reason.localeCompare(b.reason),
  );

  const plannedFindings = steps.reduce((sum, s) => sum + s.findingsEliminated, 0);
  return {
    steps,
    unresolvable,
    summary: {
      findings: considered.length,
      plannedFindings,
      unresolvableFindings: unresolvable.length,
      skippedExisting,
      steps: steps.length,
      breakingSteps: steps.filter((s) => s.breaking).length,
    },
  };
}

/** Human rendering of a plan, one numbered step per action. */
export function renderUpgradePlan(plan: UpgradePlan): string {
  const { summary } = plan;
  const lines: string[] = [
    `upgrade plan: ${summary.steps} step(s) clearing ${summary.plannedFindings} of ` +
      `${summary.findings} finding(s)` +
      (summary.breakingSteps > 0 ? `, ${summary.breakingSteps} breaking` : "") +
      (summary.skippedExisting > 0
        ? `, ${summary.skippedExisting} baseline-existing finding(s) skipped`
        : ""),
  ];
  if (plan.steps.length === 0) lines.push("  no upgrade steps");
  plan.steps.forEach((step, i) => {
    const flags = [
      step.breaking ? "BREAKING" : step.breakingLevel,
      `${step.findingsEliminated} finding(s)`,
      ...(step.advisoryIds.length > 0 ? [step.advisoryIds.join(", ")] : []),
    ].join("; ");
    lines.push(`  ${i + 1}. [${step.kind}] ${step.action} (${flags})`);
    for (const req of step.requirements) {
      if (step.kind !== "upgrade-ancestor" && req.packageName === step.subject.name) continue;
      lines.push(
        `       requires ${req.packageName}` +
          `${req.lockedVersion ? `@${req.lockedVersion}` : ""} -> ${req.requiredVersion} or later` +
          ` (${req.breakingLevel}${req.advisoryIds.length > 0 ? `; ${req.advisoryIds.join(", ")}` : ""})`,
      );
    }
  });
  if (plan.unresolvable.length > 0) {
    lines.push(`  unresolvable (${plan.unresolvable.length}):`);
    for (const u of plan.unresolvable) {
      lines.push(
        `    - ${u.packageName}${u.version ? `@${u.version}` : ""}` +
          `${u.advisoryId ? ` ${u.advisoryId}` : ""} [${u.reason}] ${u.detail}`,
      );
    }
  }
  return lines.join("\n");
}
