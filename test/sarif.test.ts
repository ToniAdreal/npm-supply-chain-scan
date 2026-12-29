import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  SARIF_FINGERPRINT_KEY,
  buildBaseline,
  buildSarif,
  fingerprintFinding,
  parseArgs,
  renderSarif,
  runCli,
  sarifLevelForSeverity,
  scanProject,
  type Finding,
  type ScanReport,
} from "../src/index.js";

const NOW = new Date("2026-12-29T00:00:00Z");
const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

function report(findings: Finding[]): ScanReport {
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return { findings, packagesScanned: 7, counts };
}

const TYPO: Finding = {
  ruleId: "typosquat",
  severity: "high",
  packageName: "lodahs",
  version: "1.0.0",
  evidence: 'edit distance 1 from popular package "lodash"',
  message: "lodahs looks like a typosquat of lodash; verify this is the package you meant to install.",
  dependencyPath: {
    packageName: "lodahs",
    version: "1.0.0",
    lockPath: "node_modules/lodahs",
    direct: true,
    orphan: false,
    path: [
      { name: "demo", version: "0.0.0" },
      { name: "lodahs", version: "1.0.0" },
    ],
    directAncestor: { name: "lodahs", version: "1.0.0" },
    remediation: "lodahs is a direct dependency; upgrade or remove it in package.json",
  },
};

const ORPHAN: Finding = {
  ruleId: "install-script",
  severity: "medium",
  packageName: "stray",
  version: "2.0.0",
  evidence: "scripts: postinstall",
  message: "stray runs code during install; review the script before trusting this dependency.",
  dependencyPath: {
    packageName: "stray",
    version: "2.0.0",
    lockPath: "node_modules/stray",
    direct: false,
    orphan: true,
    path: [],
    remediation: "stray is locked but unreachable; remove it from the lockfile or declare it",
  },
};

test("buildSarif: 2.1.0 log shape, driver metadata, rules sorted by id with ruleIndex wiring", () => {
  const log = buildSarif(report([TYPO, ORPHAN]), { toolVersion: "0.3.0" });
  assert.equal(log.version, "2.1.0");
  assert.match(log.$schema, /sarif-2\.1\.0\.json$/);
  assert.equal(log.runs.length, 1);
  const run = log.runs[0];
  assert.ok(run);
  assert.equal(run.tool.driver.name, "npm-supply-chain-scan");
  assert.equal(run.tool.driver.semanticVersion, "0.3.0");
  assert.deepEqual(run.invocations, [{ executionSuccessful: true }]);
  assert.deepEqual(run.properties, {
    packagesScanned: 7,
    counts: { high: 1, medium: 1, low: 0, info: 0 },
  });
  // Only fired rules are listed, sorted by id; results keep report order.
  assert.deepEqual(
    run.tool.driver.rules.map((r) => r.id),
    ["install-script", "typosquat"],
  );
  for (const result of run.results) {
    assert.equal(run.tool.driver.rules[result.ruleIndex]?.id, result.ruleId);
    assert.equal(result.kind, "fail");
  }
  const typoRule = run.tool.driver.rules[1];
  assert.equal(typoRule?.name, "Typosquat");
  assert.equal(typoRule?.defaultConfiguration.level, "error");
  assert.ok(typoRule?.properties.tags.includes("security"));
  assert.match(typoRule?.helpUri ?? "", /#rules$/);
});

test("level mapping: high=error, medium=warning, low=note, info=none, per-result level wins over rule default", () => {
  assert.equal(sarifLevelForSeverity("high"), "error");
  assert.equal(sarifLevelForSeverity("medium"), "warning");
  assert.equal(sarifLevelForSeverity("low"), "note");
  assert.equal(sarifLevelForSeverity("info"), "none");
  // non-registry-source defaults to warning but fires high over plain HTTP.
  const http: Finding = {
    ruleId: "non-registry-source",
    severity: "high",
    packageName: "plain",
    evidence: "resolved http://example.invalid/plain.tgz",
    message: "plain resolves over plain HTTP.",
  };
  const git: Finding = { ...http, severity: "medium", packageName: "gitted", evidence: "resolved git+https://example.invalid/gitted.git" };
  const run = buildSarif(report([http, git])).runs[0];
  assert.ok(run);
  assert.equal(run.tool.driver.rules.length, 1);
  assert.equal(run.tool.driver.rules[0]?.defaultConfiguration.level, "warning");
  assert.deepEqual(
    run.results.map((r) => r.level),
    ["error", "warning"],
  );
});

test("partialFingerprints reuse the baseline fingerprint verbatim; rendering is byte-deterministic", () => {
  const rep = report([TYPO, ORPHAN]);
  const run = buildSarif(rep).runs[0];
  assert.ok(run);
  assert.equal(
    run.results[0]?.partialFingerprints[SARIF_FINGERPRINT_KEY],
    fingerprintFinding(TYPO),
  );
  assert.ok(buildBaseline(rep, { now: NOW }).fingerprints.includes(fingerprintFinding(TYPO)));
  assert.equal(renderSarif(rep), renderSarif(rep));
  assert.equal(renderSarif(rep), JSON.stringify(buildSarif(rep), null, 2));
  // No wall-clock anywhere: a later render is still identical.
  assert.ok(!renderSarif(rep).includes("2026-"));
});

test("empty report is a valid empty log (uploading it clears prior alerts)", () => {
  const log = buildSarif(report([]));
  const run = log.runs[0];
  assert.ok(run);
  assert.deepEqual(run.results, []);
  assert.deepEqual(run.tool.driver.rules, []);
  assert.equal(run.tool.driver.semanticVersion, undefined);
});

test("location is the lockfile record: uri, lock-path snippet, logical package, path in message and properties", () => {
  const run = buildSarif(report([TYPO, ORPHAN]), {
    lockfileUri: "apps/web/package-lock.json",
  }).runs[0];
  assert.ok(run);
  const typo = run.results[0];
  assert.ok(typo);
  const loc = typo.locations[0];
  assert.equal(loc?.physicalLocation.artifactLocation.uri, "apps/web/package-lock.json");
  assert.equal(loc?.physicalLocation.region.startLine, 1);
  assert.equal(loc?.physicalLocation.region.snippet.text, "node_modules/lodahs");
  assert.deepEqual(loc?.logicalLocations, [
    { name: "lodahs", fullyQualifiedName: "lodahs@1.0.0", kind: "package" },
  ]);
  assert.match(typo.message.text, /Evidence: edit distance 1/);
  assert.match(typo.message.text, /path: demo@0\.0\.0 > lodahs@1\.0\.0 \(direct dependency\)/);
  assert.equal(typo.properties.locationKind, "lockfile-record");
  assert.equal(typo.properties.lockPath, "node_modules/lodahs");
  assert.equal(typo.properties.direct, true);
  assert.equal(typo.properties.orphan, false);
  // Orphans are named as orphans, never given an invented path.
  const orphan = run.results[1];
  assert.ok(orphan);
  assert.match(orphan.message.text, /path: orphan/);
  assert.equal(orphan.properties.orphan, true);
  assert.deepEqual(orphan.properties.dependencyPath?.path, []);
  // Default uri is the plain lockfile name.
  const dflt = buildSarif(report([TYPO])).runs[0]?.results[0];
  assert.equal(dflt?.locations[0]?.physicalLocation.artifactLocation.uri, "package-lock.json");
});

test("baselineState mirrors baseline gating only when baseline fingerprints are supplied", () => {
  const rep = report([TYPO, ORPHAN]);
  const plain = buildSarif(rep).runs[0];
  assert.ok(plain);
  assert.equal(plain.results[0]?.baselineState, undefined);
  const gated = buildSarif(rep, {
    baselineFingerprints: [fingerprintFinding(TYPO)],
  }).runs[0];
  assert.ok(gated);
  assert.deepEqual(
    gated.results.map((r) => r.baselineState),
    ["unchanged", "new"],
  );
});

test("malformed SARIF inputs fail closed with named errors", () => {
  const rep = report([TYPO]);
  for (const uri of ["", "/abs/package-lock.json", "https://example.invalid/package-lock.json", "../package-lock.json", "a\\package-lock.json"]) {
    assert.throws(() => buildSarif(rep, { lockfileUri: uri }), /lockfileUri/, uri);
  }
  assert.throws(() => buildSarif(rep, { toolVersion: "" }), /toolVersion/);
  const unknownRule = { ...TYPO, ruleId: "made-up-rule" } as unknown as Finding;
  assert.throws(() => buildSarif(report([unknownRule])), /unknown ruleId/);
  const unknownSeverity = { ...TYPO, severity: "critical" } as unknown as Finding;
  assert.throws(() => buildSarif(report([unknownSeverity])), /unknown severity/);
  assert.throws(() => buildSarif(report([{ ...TYPO, evidence: "" }])), /evidence/);
});

test("scanProject findings export end to end (typosquat + install script)", () => {
  const rep = scanProject({
    packageJson: { name: "demo", dependencies: { lodahs: "^1.0.0" } },
    lockfile: {
      name: "demo",
      lockfileVersion: 3,
      packages: {
        "": { name: "demo", version: "0.0.0", dependencies: { lodahs: "^1.0.0" } },
        "node_modules/lodahs": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
          integrity: SHA,
          hasInstallScript: true,
        },
      },
    },
    options: { now: NOW },
  });
  const run = buildSarif(rep).runs[0];
  assert.ok(run);
  assert.deepEqual(
    run.results.map((r) => r.ruleId).sort(),
    ["install-script", "typosquat"],
  );
  assert.ok(run.results.every((r) => r.properties.dependencyPath !== undefined));
});

test("CLI --format sarif: parsing, conflicts, exit-code gate, baseline combination", async () => {
  assert.equal(parseArgs(["--format", "sarif"]).format, "sarif");
  assert.equal(parseArgs(["--format=sarif"]).format, "sarif");
  assert.equal(parseArgs(["--json"]).format, "json");
  assert.equal(parseArgs(["--json", "--format", "json"]).json, true);
  assert.throws(() => parseArgs(["--format", "yaml"]), /--format expects/);
  assert.throws(() => parseArgs(["--json", "--format", "sarif"]), /--json cannot be combined/);
  assert.throws(() => parseArgs(["--format", "sarif", "--format", "json"]), /given twice/);
  assert.throws(() => parseArgs(["--sbom", "--format", "sarif"]), /--sbom cannot be combined/);
  assert.throws(
    () => parseArgs(["--write-baseline", "b.json", "--format", "sarif"]),
    /--write-baseline cannot be combined/,
  );

  // The committed risky fixture: high typosquat trips the default gate,
  // and a relative dir maps onto the repository-relative lockfile URI.
  let out = "";
  const code = await runCli(["fixtures/demo-project", "--format", "sarif"], {
    stdout: (t) => { out += t; },
    stderr: () => {},
    now: NOW,
  });
  assert.equal(code, 1);
  const log = JSON.parse(out) as ReturnType<typeof buildSarif>;
  const run = log.runs[0];
  assert.ok(run);
  assert.ok(run.results.some((r) => r.ruleId === "typosquat" && r.level === "error"));
  assert.equal(
    run.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
    "fixtures/demo-project/package-lock.json",
  );

  // Baseline combination: accepted findings export as unchanged and do
  // not gate; the exit code still comes from the baseline diff.
  const dir = mkdtempSync(join(tmpdir(), "sarif-cli-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "demo", dependencies: { lodahs: "^1.0.0" } }));
  writeFileSync(
    join(dir, "package-lock.json"),
    JSON.stringify({
      name: "demo",
      lockfileVersion: 3,
      packages: {
        "": { name: "demo", version: "0.0.0", dependencies: { lodahs: "^1.0.0" } },
        "node_modules/lodahs": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
          integrity: SHA,
          hasInstallScript: true,
        },
      },
    }),
  );
  const baselinePath = join(dir, "baseline.json");
  const io = { stdout: () => {}, stderr: () => {}, now: NOW };
  assert.equal(await runCli([dir, "--write-baseline", baselinePath], io), 0);
  let gatedOut = "";
  const gatedCode = await runCli([dir, "--baseline", baselinePath, "--format", "sarif"], {
    stdout: (t) => { gatedOut += t; },
    stderr: () => {},
    now: NOW,
  });
  assert.equal(gatedCode, 0);
  const gated = (JSON.parse(gatedOut) as ReturnType<typeof buildSarif>).runs[0];
  assert.ok(gated);
  assert.ok(gated.results.length > 0);
  assert.ok(gated.results.every((r) => r.baselineState === "unchanged"));
});
