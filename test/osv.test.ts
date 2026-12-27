import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  compareVersions,
  matchAdvisories,
  parseArgs,
  parseOsvAdvisories,
  runCli,
  scanProject,
  type OsvAdvisory,
} from "../src/index.js";

const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

function advisory(extra: Partial<OsvAdvisory> = {}): OsvAdvisory {
  return {
    id: "GHSA-test-0001",
    aliases: ["CVE-2026-0001"],
    summary: "Prototype pollution in example-lib",
    database_specific: { severity: "HIGH" },
    references: [{ type: "ADVISORY", url: "https://github.com/advisories/GHSA-test-0001" }],
    affected: [{
      package: { ecosystem: "npm", name: "example-lib" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.3" }] }],
    }],
    ...extra,
  };
}

function lockfile(name: string, version: string): unknown {
  return {
    lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "0.0.0" },
      [`node_modules/${name}`]: {
        version,
        resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
        integrity: SHA,
      },
    },
  };
}

test("compareVersions orders core, prerelease, and build metadata", () => {
  assert.equal(compareVersions("1.2.3", "1.2.3"), 0);
  assert.equal(compareVersions("v1.2.3+build", "1.2.3"), 0);
  assert.ok(compareVersions("1.10.0", "1.9.9") > 0);
  assert.ok(compareVersions("1.0.0-rc.1", "1.0.0") < 0);
  assert.ok(compareVersions("1.0.0-alpha.1", "1.0.0-alpha.beta") < 0);
  assert.ok(compareVersions("2.0", "2.0.0") === 0);
});

test("introduced is inclusive and fixed is exclusive", () => {
  const adv = [advisory()];
  assert.equal(matchAdvisories([{ name: "example-lib", version: "0.9.9" }], adv).length, 0);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.0.0" }], adv).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.2.2" }], adv).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.2.3" }], adv).length, 0);
  const [match] = matchAdvisories([{ name: "example-lib", version: "1.1.0" }], adv);
  assert.equal(match?.fixedVersion, "1.2.3");
  assert.equal(match?.affectedSpan, ">=1.0.0 <1.2.3");
  assert.equal(match?.severity, "high");
});

test("introduced 0, last_affected, and reintroduced spans", () => {
  const adv = [advisory({
    affected: [{
      package: { ecosystem: "npm", name: "example-lib" },
      ranges: [{
        type: "ECOSYSTEM",
        events: [
          { introduced: "0" }, { last_affected: "0.5.0" },
          { introduced: "2.0.0" }, { fixed: "2.0.1" },
        ],
      }],
    }],
  })];
  assert.equal(matchAdvisories([{ name: "example-lib", version: "0.1.0" }], adv).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "0.5.0" }], adv).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.0.0" }], adv).length, 0);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "2.0.0" }], adv).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "2.0.1" }], adv).length, 0);
});

test("explicit version lists, withdrawn records, and other ecosystems", () => {
  const explicit = advisory({
    affected: [{ package: { ecosystem: "npm", name: "example-lib" }, versions: ["3.0.0"] }],
  });
  assert.equal(matchAdvisories([{ name: "example-lib", version: "3.0.0" }], [explicit]).length, 1);
  assert.equal(matchAdvisories([{ name: "example-lib", version: "3.0.1" }], [explicit]).length, 0);
  const withdrawn = advisory({ withdrawn: "2026-01-01T00:00:00Z" });
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.1.0" }], [withdrawn]).length, 0);
  const pypi = advisory({
    affected: [{
      package: { ecosystem: "PyPI", name: "example-lib" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }],
    }],
  });
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.1.0" }], [pypi]).length, 0);
});

test("severity labels map down, unlabeled advisories stay high", () => {
  const moderate = advisory({ database_specific: { severity: "MODERATE" } });
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.1.0" }], [moderate])[0]?.severity, "medium");
  const low = advisory({ database_specific: { severity: "LOW" } });
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.1.0" }], [low])[0]?.severity, "low");
  const unlabeled = advisory();
  delete unlabeled.database_specific;
  assert.equal(matchAdvisories([{ name: "example-lib", version: "1.1.0" }], [unlabeled])[0]?.severity, "high");
});

test("parseOsvAdvisories accepts record, array, and vulns wrapper; fails closed", () => {
  assert.equal(parseOsvAdvisories(advisory()).length, 1);
  assert.equal(parseOsvAdvisories([advisory()]).length, 1);
  assert.equal(parseOsvAdvisories({ vulns: [advisory()] }).length, 1);
  assert.throws(() => parseOsvAdvisories({ nope: true }), /advisories must be/);
  assert.throws(() => parseOsvAdvisories([{ affected: [] }]), /no string `id`/);
  assert.throws(() => parseOsvAdvisories([{ id: "X", affected: {} }]), /non-array/);
});

test("scanProject emits known-vulnerability with quoted evidence", () => {
  const report = scanProject({ lockfile: lockfile("example-lib", "1.1.0"), advisories: [advisory()] });
  const hits = report.findings.filter((f) => f.ruleId === "known-vulnerability");
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.severity, "high");
  assert.match(hits[0]?.evidence ?? "", /GHSA-test-0001 \(CVE-2026-0001\) affects >=1\.0\.0 <1\.2\.3; fixed in 1\.2\.3/);
  assert.match(hits[0]?.message ?? "", /Upgrade to 1\.2\.3/);
  const clean = scanProject({ lockfile: lockfile("example-lib", "1.2.3"), advisories: [advisory()] });
  assert.equal(clean.findings.filter((f) => f.ruleId === "known-vulnerability").length, 0);
  assert.throws(
    () => scanProject({ lockfile: lockfile("example-lib", "1.1.0"), advisories: "broken" }),
    /advisories must be/,
  );
});

test("nested duplicate versions are matched independently", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "0.0.0" },
      "node_modules/example-lib": { version: "1.2.3", resolved: "https://registry.npmjs.org/example-lib/-/example-lib-1.2.3.tgz", integrity: SHA },
      "node_modules/wrapper/node_modules/example-lib": { version: "1.1.0", resolved: "https://registry.npmjs.org/example-lib/-/example-lib-1.1.0.tgz", integrity: SHA },
    },
  };
  const report = scanProject({ lockfile: lock, advisories: [advisory()] });
  const hits = report.findings.filter((f) => f.ruleId === "known-vulnerability");
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.version, "1.1.0");
});

test("CLI --advisories gates on matches and fails closed on malformed files", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nscs-osv-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "demo", dependencies: { "example-lib": "^1.1.0" } }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockfile("example-lib", "1.1.0")));
  const advPath = join(dir, "osv.json");
  writeFileSync(advPath, JSON.stringify({ vulns: [advisory()] }));
  assert.equal(parseArgs([dir, "--advisories", advPath]).advisoriesPath, advPath);
  let out = "";
  const code = await runCli([dir, "--advisories", advPath], { stdout: (t) => { out += t; }, stderr: () => {} });
  assert.equal(code, 1);
  assert.match(out, /known-vulnerability example-lib@1\.1\.0/);
  writeFileSync(advPath, JSON.stringify({ nope: true }));
  let err = "";
  const bad = await runCli([dir, "--advisories", advPath], { stdout: () => {}, stderr: (t) => { err += t; } });
  assert.equal(bad, 2);
  assert.match(err, /advisories must be/);
});
