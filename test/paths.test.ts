import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildBaseline,
  diffBaseline,
  explainDependencyPaths,
  explanationForPackage,
  fingerprintFinding,
  formatDependencyPath,
  remediationFor,
  renderHumanReport,
  renderJsonReport,
  scanProject,
  type DependencyPathExplanation,
  type OsvAdvisory,
} from "../src/index.js";

const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

interface PkgSpec {
  version: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

/** Build a lockfileVersion 3 lockfile; keys are lock paths ("a", "b/node_modules/x", "@s/p"). */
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
      ...(spec.optionalDependencies ? { optionalDependencies: spec.optionalDependencies } : {}),
      ...(spec.peerDependencies ? { peerDependencies: spec.peerDependencies } : {}),
    };
  }
  return { name: "demo", lockfileVersion: 3, packages };
}

function byName(
  explanations: DependencyPathExplanation[],
  name: string,
  version?: string,
): DependencyPathExplanation {
  const hit = explanations.find(
    (e) => e.packageName === name && (version === undefined || e.version === version),
  );
  assert.ok(hit, `expected an explanation for ${name}@${version ?? "*"}`);
  return hit;
}

function labels(e: DependencyPathExplanation): string[] {
  return e.path.map((s) => (s.version ? `${s.name}@${s.version}` : s.name));
}

test("paths: shortest introduction path wins over a longer chain (recomputed)", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { mid: "^1.0.0" } },
      mid: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      beta: { version: "2.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const vuln = byName(explainDependencyPaths(lock), "vuln");
  assert.deepEqual(labels(vuln), ["demo", "beta@2.0.0", "vuln@1.0.0"]);
  assert.equal(vuln.direct, false);
  assert.equal(vuln.orphan, false);
  assert.deepEqual(vuln.directAncestor, { name: "beta", version: "2.0.0" });
});

test("paths: equal-length ties break to the lexicographically smallest path, order-independent", () => {
  const lock = lockV3(
    // zeta declared first on purpose: declaration order must not decide.
    { zeta: "^1.0.0", alpha: "^1.0.0" },
    {
      zeta: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const vuln = byName(explainDependencyPaths(lock), "vuln");
  assert.deepEqual(labels(vuln), ["demo", "alpha@1.0.0", "vuln@1.0.0"]);
});

test("paths: a direct dependency that is also transitive reports the direct path", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", vuln: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const vuln = byName(explainDependencyPaths(lock), "vuln");
  assert.equal(vuln.direct, true);
  assert.deepEqual(labels(vuln), ["demo", "vuln@1.0.0"]);
  assert.match(vuln.remediation, /direct dependency/);
});

test("paths: nested copies of one name at different versions stay distinct", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", beta: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { shared: "^1.0.0" } },
      shared: { version: "1.0.0" },
      beta: { version: "1.0.0", dependencies: { shared: "^2.0.0" } },
      "beta/node_modules/shared": { version: "2.0.0" },
    },
  );
  const explanations = explainDependencyPaths(lock);
  const v1 = byName(explanations, "shared", "1.0.0");
  const v2 = byName(explanations, "shared", "2.0.0");
  assert.equal(v1.lockPath, "node_modules/shared");
  assert.equal(v2.lockPath, "node_modules/beta/node_modules/shared");
  assert.deepEqual(labels(v1), ["demo", "alpha@1.0.0", "shared@1.0.0"]);
  assert.deepEqual(labels(v2), ["demo", "beta@1.0.0", "shared@2.0.0"]);
  // A finding pinned to 2.0.0 must not be explained by the 1.0.0 copy.
  assert.equal(explanationForPackage(explanations, "shared", "2.0.0")?.lockPath, v2.lockPath);
});

test("paths: unreachable lock entries are named orphans with no invented path", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0" },
      stray: { version: "3.0.0", dependencies: { "stray-child": "^1.0.0" } },
      "stray-child": { version: "1.0.0" },
    },
  );
  const explanations = explainDependencyPaths(lock);
  for (const name of ["stray", "stray-child"]) {
    const e = byName(explanations, name);
    assert.equal(e.orphan, true, name);
    assert.equal(e.direct, false, name);
    assert.deepEqual(e.path, [], name);
    assert.equal(e.directAncestor, undefined, name);
    assert.match(e.remediation, /orphan/);
    assert.match(formatDependencyPath(e), /^path: orphan/);
  }
});

test("paths: peerDependencies do not introduce a package", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0", peerDependencies: { host: "^1.0.0" } },
      host: { version: "1.0.0" },
    },
  );
  assert.equal(byName(explainDependencyPaths(lock), "host").orphan, true);
});

test("paths: dependency cycles terminate with the shortest path", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { beta: "^1.0.0" } },
      beta: { version: "1.0.0", dependencies: { alpha: "^1.0.0" } },
    },
  );
  const explanations = explainDependencyPaths(lock);
  assert.deepEqual(labels(byName(explanations, "beta")), ["demo", "alpha@1.0.0", "beta@1.0.0"]);
  assert.deepEqual(labels(byName(explanations, "alpha")), ["demo", "alpha@1.0.0"]);
});

test("paths: remediation names the upgrade target (direct) or direct ancestor (transitive)", () => {
  const lock = lockV3(
    { alpha: "^1.0.0", directvuln: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
      directvuln: { version: "1.0.0" },
    },
  );
  const explanations = explainDependencyPaths(lock);
  const transitive = byName(explanations, "vuln");
  assert.match(
    remediationFor(transitive, "1.2.3"),
    /upgrade direct dependency alpha@1\.0\.0 to a release that pulls vuln 1\.2\.3 or later/,
  );
  const direct = byName(explanations, "directvuln");
  assert.equal(
    remediationFor(direct, "1.2.3"),
    "upgrade direct dependency directvuln to 1.2.3 or later",
  );
});

test("paths: lockfileVersion 1 requires/nested tree resolves, package.json marks direct", () => {
  const lockV1 = {
    lockfileVersion: 1,
    dependencies: {
      alpha: {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
        integrity: SHA,
        requires: { vuln: "^1.0.0" },
      },
      vuln: {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/vuln/-/vuln-1.0.0.tgz",
        integrity: SHA,
      },
      stray: {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/stray/-/stray-1.0.0.tgz",
        integrity: SHA,
      },
    },
  };
  const explanations = explainDependencyPaths(lockV1, {
    name: "demo",
    dependencies: { alpha: "^1.0.0" },
  });
  assert.deepEqual(labels(byName(explanations, "vuln")), ["demo", "alpha@1.0.0", "vuln@1.0.0"]);
  assert.equal(byName(explanations, "alpha").direct, true);
  assert.equal(byName(explanations, "stray").orphan, true);
});

test("paths: scoped names resolve through nested node_modules", () => {
  const lock = lockV3(
    { "@acme/app": "^1.0.0" },
    {
      "@acme/app": { version: "1.0.0", dependencies: { "@acme/lib": "^2.0.0" } },
      "@acme/app/node_modules/@acme/lib": { version: "2.0.0" },
      "@acme/lib": { version: "1.0.0" },
    },
  );
  const explanations = explainDependencyPaths(lock);
  const nested = byName(explanations, "@acme/lib", "2.0.0");
  assert.deepEqual(labels(nested), ["demo", "@acme/app@1.0.0", "@acme/lib@2.0.0"]);
  // The top-level 1.0.0 copy is reached by nobody: orphan, not merged.
  assert.equal(byName(explanations, "@acme/lib", "1.0.0").orphan, true);
});

test("paths: malformed lockfiles fail closed", () => {
  assert.throws(() => explainDependencyPaths(null), /must be a JSON object/);
  assert.throws(() => explainDependencyPaths({ lockfileVersion: 3 }), /neither a `packages` map/);
  assert.throws(
    () => explainDependencyPaths(lockV3({}, {}), "not-an-object"),
    /package\.json must be a JSON object/,
  );
});

function vulnAdvisory(): OsvAdvisory {
  return {
    id: "GHSA-test-0001",
    summary: "Prototype pollution in vuln",
    database_specific: { severity: "HIGH" },
    affected: [{
      package: { ecosystem: "npm", name: "vuln" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }] }],
    }],
  };
}

test("scan: known-vulnerability findings carry path + ancestor remediation in human and JSON reports", () => {
  const lock = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const report = scanProject({ lockfile: lock, advisories: [vulnAdvisory()] });
  const finding = report.findings.find((f) => f.ruleId === "known-vulnerability");
  assert.ok(finding?.dependencyPath);
  assert.deepEqual(labels(finding.dependencyPath), ["demo", "alpha@1.0.0", "vuln@1.0.0"]);
  assert.match(finding.dependencyPath.remediation, /alpha@1\.0\.0.*vuln 1\.2\.3 or later/);

  const human = renderHumanReport(report);
  assert.match(human, /path: demo > alpha@1\.0\.0 > vuln@1\.0\.0 \(transitive\)/);
  const json = JSON.parse(renderJsonReport(report)) as {
    findings: { dependencyPath?: { directAncestor?: { name: string } } }[];
  };
  assert.equal(json.findings[0]?.dependencyPath?.directAncestor?.name, "alpha");
});

test("scan: lockfile-drift findings carry no path (package absent from the graph)", () => {
  const lock = lockV3({ alpha: "^1.0.0" }, { alpha: { version: "1.0.0" } });
  const report = scanProject({
    packageJson: { name: "demo", dependencies: { alpha: "^1.0.0", ghost: "^1.0.0" } },
    lockfile: lock,
  });
  const drift = report.findings.find((f) => f.ruleId === "lockfile-drift");
  assert.ok(drift);
  assert.equal(drift.dependencyPath, undefined);
});

test("baseline: a path change alone does not mint a new finding", () => {
  const viaAlpha = lockV3(
    { alpha: "^1.0.0" },
    {
      alpha: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const viaBeta = lockV3(
    { beta: "^1.0.0" },
    {
      beta: { version: "1.0.0", dependencies: { vuln: "^1.0.0" } },
      vuln: { version: "1.0.0" },
    },
  );
  const before = scanProject({ lockfile: viaAlpha, advisories: [vulnAdvisory()] });
  const after = scanProject({ lockfile: viaBeta, advisories: [vulnAdvisory()] });
  const fBefore = before.findings.find((f) => f.ruleId === "known-vulnerability");
  const fAfter = after.findings.find((f) => f.ruleId === "known-vulnerability");
  assert.ok(fBefore && fAfter);
  // The paths really did change…
  assert.notDeepEqual(labels(fBefore.dependencyPath as DependencyPathExplanation),
    labels(fAfter.dependencyPath as DependencyPathExplanation));
  // …but the fingerprint and the baseline verdict did not.
  assert.equal(fingerprintFinding(fBefore), fingerprintFinding(fAfter));
  const diff = diffBaseline(after, buildBaseline(before));
  assert.equal(diff.counts.new, 0);
  assert.equal(diff.counts.existing, 1);
});
