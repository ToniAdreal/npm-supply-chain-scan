import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  breakingLevelBetween,
  parseArgs,
  planUpgrades,
  renderUpgradePlan,
  runCli,
  upgradeFindingsFromMatches,
  type AdvisoryMatch,
  type UpgradeFindingInput,
} from "../src/index.js";

const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

interface PkgSpec {
  version: string;
  dependencies?: Record<string, string>;
}

/** Build a lockfileVersion 3 lockfile; keys are lock paths ("a", "b/node_modules/x"). */
function lockV3(rootDeps: Record<string, string>, pkgs: Record<string, PkgSpec>): unknown {
  const packages: Record<string, unknown> = {
    "": { name: "demo", version: "0.0.0", dependencies: rootDeps },
  };
  for (const [path, spec] of Object.entries(pkgs)) {
    const name = path.split("node_modules/").pop() as string;
    packages[`node_modules/${path}`] = {
      version: spec.version,
      resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${spec.version}.tgz`,
      integrity: SHA,
      ...(spec.dependencies ? { dependencies: spec.dependencies } : {}),
    };
  }
  return { name: "demo", lockfileVersion: 3, packages };
}

function finding(
  packageName: string,
  version: string,
  advisoryId: string,
  fixedVersion?: string,
): UpgradeFindingInput {
  const f: UpgradeFindingInput = { packageName, version, advisoryId, severity: "high" };
  if (fixedVersion !== undefined) f.fixedVersion = fixedVersion;
  return f;
}

test("upgrade plan: findings sharing one direct ancestor collapse into one step", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.4.0", dependencies: { vuln: "^1.0.0", other: "^2.0.0" } },
      vuln: { version: "1.0.0" },
      other: { version: "2.0.0" },
    },
  );
  const plan = planUpgrades({
    lockfile: lock,
    findings: [
      finding("vuln", "1.0.0", "GHSA-1", "1.2.3"),
      finding("other", "2.0.0", "GHSA-2", "2.1.0"),
      finding("vuln", "1.0.0", "GHSA-3", "1.3.0"),
    ],
  });
  assert.equal(plan.steps.length, 1);
  const step = plan.steps[0] as NonNullable<(typeof plan.steps)[0]>;
  assert.equal(step.kind, "upgrade-ancestor");
  assert.deepEqual(step.subject, { name: "alpha", version: "1.4.0" });
  assert.equal(step.targetVersion, undefined, "ancestor target release cannot be named from the lockfile");
  assert.equal(step.findingsEliminated, 3);
  assert.deepEqual(step.advisoryIds, ["GHSA-1", "GHSA-2", "GHSA-3"]);
  // vuln's two fixed versions merge: smallest version clearing both is
  // their maximum (each fixed version is a lower bound), recomputed here.
  const vulnReq = step.requirements.find((r) => r.packageName === "vuln");
  assert.deepEqual(vulnReq?.fixedVersions, ["1.2.3", "1.3.0"]);
  assert.equal(vulnReq?.requiredVersion, "1.3.0");
  assert.equal(vulnReq?.breakingLevel, "minor");
  assert.equal(plan.summary.plannedFindings, 3);
  assert.equal(plan.summary.unresolvableFindings, 0);
  assert.match(step.action, /upgrade direct dependency alpha@1\.4\.0 to a release that pulls/);
  assert.match(step.action, /vuln 1\.3\.0 or later/);
});

test("upgrade plan: direct dependency gets one minimal target across advisories", () => {
  const lock = lockV3({ alpha: "^1.0.0" }, { alpha: { version: "1.4.0" } });
  const plan = planUpgrades({
    lockfile: lock,
    findings: [
      finding("alpha", "1.4.0", "GHSA-1", "1.4.1"),
      finding("alpha", "1.4.0", "GHSA-2", "1.5.0"),
      finding("alpha", "1.4.0", "GHSA-2", "1.5.0"), // duplicate input collapses
    ],
  });
  assert.equal(plan.summary.findings, 2, "duplicate finding counted once");
  assert.equal(plan.steps.length, 1);
  const step = plan.steps[0] as NonNullable<(typeof plan.steps)[0]>;
  assert.equal(step.kind, "upgrade-direct");
  assert.equal(step.targetVersion, "1.5.0");
  assert.equal(step.breakingLevel, "minor");
  assert.equal(step.breaking, false);
  assert.match(step.action, /upgrade direct dependency alpha@1\.4\.0 to 1\.5\.0 or later/);
});

test("upgrade plan: vulnerable ancestor merges its own and transitive findings into one step", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.4.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  // Transitive finding first, so the step starts as an ancestor step and
  // must be promoted when alpha's own advisory arrives.
  const plan = planUpgrades({
    lockfile: lock,
    findings: [
      finding("vuln", "1.0.0", "GHSA-1", "1.2.0"),
      finding("alpha", "1.4.0", "GHSA-2", "1.4.2"),
    ],
  });
  assert.equal(plan.steps.length, 1);
  const step = plan.steps[0] as NonNullable<(typeof plan.steps)[0]>;
  assert.equal(step.kind, "upgrade-direct");
  assert.equal(step.targetVersion, "1.4.2");
  assert.equal(step.findingsEliminated, 2);
  assert.deepEqual(
    step.requirements.map((r) => r.packageName),
    ["alpha", "vuln"],
  );
});

test("upgrade plan: copy reachable through two direct ancestors becomes an override step", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      beta: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const plan = planUpgrades({
    lockfile: lock,
    findings: [finding("vuln", "1.0.0", "GHSA-1", "2.0.0")],
  });
  assert.equal(plan.steps.length, 1);
  const step = plan.steps[0] as NonNullable<(typeof plan.steps)[0]>;
  assert.equal(step.kind, "override");
  assert.deepEqual(step.subject, { name: "vuln", version: "1.0.0" });
  assert.equal(step.targetVersion, "2.0.0");
  assert.equal(step.breaking, true, "1.0.0 -> 2.0.0 crosses major");
  assert.match(step.action, /pin vuln to 2\.0\.0 or later with an override/);
});

test("upgrade plan: unresolvable findings are named with reasons, never dropped", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
      stray: { version: "3.0.0" },
    },
  );
  const plan = planUpgrades({
    lockfile: lock,
    findings: [
      finding("vuln", "1.0.0", "GHSA-nofix"),
      finding("stray", "3.0.0", "GHSA-orphan", "3.1.0"),
      finding("ghost", "9.9.9", "GHSA-absent", "10.0.0"),
      finding("alpha", "1.0.0", "GHSA-stale", "1.0.0"),
    ],
  });
  assert.equal(plan.steps.length, 0);
  assert.equal(plan.summary.unresolvableFindings, 4);
  const byAdvisory = new Map(plan.unresolvable.map((u) => [u.advisoryId, u.reason]));
  assert.equal(byAdvisory.get("GHSA-nofix"), "no-fixed-version");
  assert.equal(byAdvisory.get("GHSA-orphan"), "orphan");
  assert.equal(byAdvisory.get("GHSA-absent"), "not-in-lockfile");
  assert.equal(byAdvisory.get("GHSA-stale"), "fixed-version-not-above-locked");
  const rendered = renderUpgradePlan(plan);
  assert.match(rendered, /unresolvable \(4\)/);
  assert.match(rendered, /\[no-fixed-version\]/);
});

test("upgrade plan: breaking steps sort after non-breaking, then by findings eliminated", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0", gamma: "^1.0.0" },
    {
      alpha: { version: "1.0.0" },
      beta: { version: "1.0.0" },
      gamma: { version: "1.0.0" },
    },
  );
  const plan = planUpgrades({
    lockfile: lock,
    findings: [
      finding("alpha", "1.0.0", "GHSA-major", "2.0.0"),
      finding("beta", "1.0.0", "GHSA-patch", "1.0.1"),
      finding("gamma", "1.0.0", "GHSA-minor-1", "1.1.0"),
      finding("gamma", "1.0.0", "GHSA-minor-2", "1.2.0"),
    ],
  });
  assert.deepEqual(
    plan.steps.map((s) => s.subject.name),
    ["gamma", "beta", "alpha"],
    "non-breaking first (gamma clears 2, beta 1), breaking alpha last",
  );
  assert.equal(plan.summary.breakingSteps, 1);
  // Deterministic: input order does not change the plan.
  const reversed = planUpgrades({
    lockfile: lock,
    findings: [
      finding("gamma", "1.0.0", "GHSA-minor-2", "1.2.0"),
      finding("gamma", "1.0.0", "GHSA-minor-1", "1.1.0"),
      finding("beta", "1.0.0", "GHSA-patch", "1.0.1"),
      finding("alpha", "1.0.0", "GHSA-major", "2.0.0"),
    ],
  });
  assert.deepEqual(reversed, plan);
});

test("breakingLevelBetween: semver levels including the 0.x rule", () => {
  assert.equal(breakingLevelBetween("1.2.3", "2.0.0"), "major");
  assert.equal(breakingLevelBetween("1.2.3", "1.3.0"), "minor");
  assert.equal(breakingLevelBetween("1.2.3", "1.2.4"), "patch");
  assert.equal(breakingLevelBetween("0.2.3", "0.3.0"), "major", "0.x minor may break");
  assert.equal(breakingLevelBetween("0.0.3", "0.0.4"), "major", "0.0.x patch may break");
  assert.equal(breakingLevelBetween("0.2.3", "0.2.4"), "patch");
  assert.equal(breakingLevelBetween("1.2.3-beta.1", "1.2.3"), "prerelease");
  assert.equal(breakingLevelBetween("1.2.3", "1.2.3"), "none");
  assert.throws(() => breakingLevelBetween("latest", "1.0.0"), /unparseable/);
});

test("upgrade plan: onlyNew plans baseline-new findings and fails closed without fingerprints", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0" },
    { alpha: { version: "1.0.0" }, beta: { version: "1.0.0" } },
  );
  const findings: UpgradeFindingInput[] = [
    { ...finding("alpha", "1.0.0", "GHSA-1", "1.0.1"), fingerprint: "fp-new" },
    { ...finding("beta", "1.0.0", "GHSA-2", "1.0.1"), fingerprint: "fp-existing" },
  ];
  const plan = planUpgrades(
    { lockfile: lock, findings },
    { onlyNew: true, newFingerprints: ["fp-new"] },
  );
  assert.deepEqual(plan.steps.map((s) => s.subject.name), ["alpha"]);
  assert.equal(plan.summary.skippedExisting, 1);
  assert.equal(plan.summary.findings, 1);
  assert.throws(
    () => planUpgrades({ lockfile: lock, findings }, { onlyNew: true }),
    /requires newFingerprints/,
  );
  assert.throws(
    () =>
      planUpgrades(
        { lockfile: lock, findings: [finding("alpha", "1.0.0", "GHSA-1", "1.0.1")] },
        { onlyNew: true, newFingerprints: [] },
      ),
    /needs a fingerprint/,
  );
});

test("upgrade plan: malformed findings fail closed", () => {
  const lock = lockV3({ alpha: "^1.0.0" }, { alpha: { version: "1.0.0" } });
  assert.throws(
    () => planUpgrades({ lockfile: lock, findings: [{ packageName: "" }] }),
    /no packageName/,
  );
  assert.throws(
    () =>
      planUpgrades({
        lockfile: lock,
        findings: [finding("alpha", "1.0.0", "GHSA-1", "latest")],
      }),
    /unparseable fixedVersion/,
  );
});

test("upgradeFindingsFromMatches preserves fixed versions and drops absent ones", () => {
  const matches: AdvisoryMatch[] = [
    {
      advisoryId: "GHSA-1",
      aliases: [],
      packageName: "vuln",
      version: "1.0.0",
      affectedSpan: ">=0 <1.2.3",
      fixedVersion: "1.2.3",
      severity: "high",
    },
    {
      advisoryId: "GHSA-2",
      aliases: [],
      packageName: "other",
      version: "2.0.0",
      affectedSpan: ">=0",
      severity: "medium",
    },
  ];
  const findings = upgradeFindingsFromMatches(matches);
  assert.equal(findings[0]?.fixedVersion, "1.2.3");
  assert.equal(findings[1]?.fixedVersion, undefined);
  assert.equal(findings[1]?.severity, "medium");
});

test("CLI --upgrade-plan: appends the plan, gates as before, rejects bad combinations", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-upgrade-plan-"));
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.4.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lock));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "demo", version: "0.0.0", dependencies: { alpha: "^1.0.0" } }),
  );
  const advisoriesPath = join(dir, "osv.json");
  writeFileSync(
    advisoriesPath,
    JSON.stringify([
      {
        id: "GHSA-test-0001",
        summary: "Prototype pollution in vuln",
        affected: [
          {
            package: { ecosystem: "npm", name: "vuln" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }] }],
          },
        ],
      },
    ]),
  );

  let out = "";
  let err = "";
  const code = await runCli([dir, "--advisories", advisoriesPath, "--upgrade-plan"], {
    stdout: (t) => { out += t; },
    stderr: (t) => { err += t; },
  });
  assert.equal(code, 1, "high finding still gates");
  assert.equal(err, "");
  assert.match(out, /upgrade plan: 1 step\(s\) clearing 1 of 1 finding\(s\)/);
  assert.match(out, /\[upgrade-ancestor\] upgrade direct dependency alpha@1\.4\.0/);
  assert.match(out, /requires vuln@1\.0\.0 -> 1\.2\.3 or later \(minor; GHSA-test-0001\)/);

  // Combinations fail closed at parse time with named errors.
  assert.throws(() => parseArgs([dir, "--upgrade-plan"]), /needs --advisories/);
  assert.throws(
    () => parseArgs([dir, "--advisories", advisoriesPath, "--upgrade-plan", "--format", "sarif"]),
    /human-report section/,
  );
  assert.throws(
    () => parseArgs([dir, "--advisories", advisoriesPath, "--upgrade-plan", "--sbom"]),
    /cannot be combined with --sbom/,
  );
  assert.throws(
    () =>
      parseArgs([dir, "--advisories", advisoriesPath, "--upgrade-plan", "--write-baseline", "b.json"]),
    /cannot be combined with --write-baseline/,
  );
  assert.equal(parseArgs([dir, "--advisories", advisoriesPath, "--upgrade-plan"]).upgradePlan, true);
});

test("CLI --upgrade-plan with --baseline plans only new findings", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-upgrade-plan-baseline-"));
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0" },
    { alpha: { version: "1.0.0" }, beta: { version: "1.0.0" } },
  );
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lock));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({
      name: "demo",
      version: "0.0.0",
      dependencies: { alpha: "^1.0.0", beta: "^1.0.0" },
    }),
  );
  const advisoryFor = (id: string, name: string) => ({
    id,
    affected: [
      {
        package: { ecosystem: "npm", name },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }],
      },
    ],
  });
  const onePath = join(dir, "osv-one.json");
  const bothPath = join(dir, "osv-both.json");
  writeFileSync(onePath, JSON.stringify([advisoryFor("GHSA-alpha", "alpha")]));
  writeFileSync(
    bothPath,
    JSON.stringify([advisoryFor("GHSA-alpha", "alpha"), advisoryFor("GHSA-beta", "beta")]),
  );
  const baselinePath = join(dir, "baseline.json");
  const io = { stdout: () => {}, stderr: () => {} };
  assert.equal(
    await runCli([dir, "--advisories", onePath, "--write-baseline", baselinePath], io),
    0,
  );
  let out = "";
  const code = await runCli(
    [dir, "--advisories", bothPath, "--baseline", baselinePath, "--upgrade-plan"],
    { stdout: (t) => { out += t; }, stderr: () => {} },
  );
  assert.equal(code, 1, "the new beta finding gates");
  assert.match(out, /upgrade plan: 1 step\(s\) clearing 1 of 1 finding\(s\), 1 baseline-existing/);
  assert.match(out, /upgrade direct dependency beta@1\.0\.0 to 1\.0\.1 or later/);
  assert.doesNotMatch(out, /upgrade direct dependency alpha/);
});
