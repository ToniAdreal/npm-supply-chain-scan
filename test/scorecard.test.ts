import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  evaluateScorecards,
  exitCodeForScorecardGate,
  normalizeRepoRef,
  parseArgs,
  parseScorecardFile,
  renderScorecardGate,
  runCli,
  type ScorecardEntry,
} from "../src/index.js";

const NOW = new Date("2027-01-01T00:00:00Z");

function card(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    date: "2026-12-15",
    repo: { name: "github.com/acme/widget", commit: "abc123" },
    scorecard: { version: "v5.0.0", commit: "def456" },
    score: 7.8,
    checks: [
      { name: "Dangerous-Workflow", score: 10, reason: "no dangerous workflows" },
      { name: "Vulnerabilities", score: 10, reason: "no vulnerabilities" },
      { name: "Maintained", score: 9, reason: "30 commits in 90 days" },
      { name: "Token-Permissions", score: 8, reason: "read-only tokens" },
      { name: "Fuzzing", score: -1, reason: "inconclusive" },
    ],
    ...overrides,
  };
}

function entry(raw: Record<string, unknown> = card(), packageName = "widget"): ScorecardEntry {
  return parseScorecardFile([{ package: packageName, scorecard: raw }]).entries[0] as ScorecardEntry;
}

const PKG = [{ name: "widget", version: "1.2.3", direct: true }];

test("scorecard: healthy card passes, inconclusive non-minimum check is named not gating", () => {
  const result = evaluateScorecards(PKG, [entry()], {}, { now: NOW });
  assert.equal(result.verdicts[0]?.status, "pass");
  assert.equal(result.verdicts[0]?.gating, false);
  assert.deepEqual(result.verdicts[0]?.inconclusiveChecks, ["Fuzzing"]);
  assert.equal(exitCodeForScorecardGate(result), 0);
  assert.match(renderScorecardGate(result), /\[PASS\] widget@1\.2\.3 — aggregate 7\.8/);
});

test("scorecard: missing card gates by default, warns when coverage not required", () => {
  const gated = evaluateScorecards(PKG, [], {}, { now: NOW });
  assert.equal(gated.verdicts[0]?.status, "missing");
  assert.equal(gated.verdicts[0]?.violations[0]?.code, "SCORECARD_MISSING");
  assert.equal(exitCodeForScorecardGate(gated), 1);
  const relaxed = evaluateScorecards(PKG, [], { requireCoverage: false }, { now: NOW });
  assert.equal(relaxed.verdicts[0]?.gating, false);
  assert.match(relaxed.verdicts[0]?.warnings[0] ?? "", /coverage not required/);
});

test("scorecard: aggregate below minimum and check below minimum both named", () => {
  const raw = card({
    score: 4.2,
    checks: [
      { name: "Dangerous-Workflow", score: 0, reason: "pull_request_target with checkout" },
      { name: "Vulnerabilities", score: 10 },
      { name: "Maintained", score: 9 },
    ],
  });
  const result = evaluateScorecards(PKG, [entry(raw)], {}, { now: NOW });
  const codes = result.verdicts[0]?.violations.map((v) => v.code);
  assert.deepEqual(codes, ["SCORECARD_AGGREGATE_BELOW_MIN", "SCORECARD_CHECK_BELOW_MIN"]);
  assert.match(result.verdicts[0]?.violations[1]?.message ?? "", /pull_request_target/);
});

test("scorecard: exact minimums pass (boundary is inclusive)", () => {
  const raw = card({
    score: 6,
    checks: [
      { name: "Dangerous-Workflow", score: 10 },
      { name: "Vulnerabilities", score: 1 },
      { name: "Maintained", score: 1 },
    ],
  });
  assert.equal(evaluateScorecards(PKG, [entry(raw)], {}, { now: NOW }).verdicts[0]?.status, "pass");
});

test("scorecard: inconclusive minimum-bearing check fails closed, warn mode downgrades", () => {
  const raw = card({
    checks: [
      { name: "Dangerous-Workflow", score: -1 },
      { name: "Vulnerabilities", score: 10 },
      { name: "Maintained", score: 9 },
    ],
  });
  const gated = evaluateScorecards(PKG, [entry(raw)], {}, { now: NOW });
  assert.equal(gated.verdicts[0]?.violations[0]?.code, "SCORECARD_CHECK_INCONCLUSIVE");
  assert.equal(gated.verdicts[0]?.gating, true);
  const warned = evaluateScorecards(PKG, [entry(raw)], { inconclusive: "warn" }, { now: NOW });
  assert.equal(warned.verdicts[0]?.gating, false);
  assert.match(warned.verdicts[0]?.warnings.join(" ") ?? "", /inconclusive/);
});

test("scorecard: minimum-bearing check absent from card gates", () => {
  const raw = card({ checks: [{ name: "Maintained", score: 9 }] });
  const result = evaluateScorecards(PKG, [entry(raw)], {}, { now: NOW });
  const missing = result.verdicts[0]?.violations.filter((v) => v.code === "SCORECARD_CHECK_MISSING");
  assert.deepEqual(missing?.map((v) => v.check), ["Dangerous-Workflow", "Vulnerabilities"]);
});

test("scorecard: stale and future-dated cards gate, age boundary exact", () => {
  const stale = evaluateScorecards(PKG, [entry(card({ date: "2026-09-01" }))], {}, { now: NOW });
  assert.equal(stale.verdicts[0]?.violations[0]?.code, "SCORECARD_STALE");
  // Exactly 90 days old is within budget; one second past it is stale.
  const atBudget = evaluateScorecards(
    PKG, [entry(card({ date: "2026-10-03T00:00:00Z" }))], {}, { now: NOW },
  );
  assert.equal(atBudget.verdicts[0]?.status, "pass");
  const pastBudget = evaluateScorecards(
    PKG, [entry(card({ date: "2026-10-02T23:59:59Z" }))], {}, { now: NOW },
  );
  assert.equal(pastBudget.verdicts[0]?.violations[0]?.code, "SCORECARD_STALE");
  const future = evaluateScorecards(PKG, [entry(card({ date: "2027-02-01" }))], {}, { now: NOW });
  assert.equal(future.verdicts[0]?.violations[0]?.code, "SCORECARD_FUTURE_DATED");
});

test("scorecard: repo identity mismatch gates, equivalent spellings match", () => {
  assert.equal(normalizeRepoRef("git+https://github.com/Acme/Widget.git"), "acme/widget");
  assert.equal(normalizeRepoRef("git@github.com:acme/widget.git"), "acme/widget");
  assert.equal(normalizeRepoRef("github.com/acme/widget/"), "acme/widget");
  assert.equal(normalizeRepoRef("https://gitlab.com/acme/widget"), "gitlab.com/acme/widget");
  const mismatch = evaluateScorecards(
    [{ name: "widget", repository: "https://github.com/other/widget" }],
    [entry()], {}, { now: NOW },
  );
  assert.equal(mismatch.verdicts[0]?.violations[0]?.code, "SCORECARD_REPO_MISMATCH");
  const match = evaluateScorecards(
    [{ name: "widget", repository: "git+https://github.com/ACME/widget.git" }],
    [entry()], {}, { now: NOW },
  );
  assert.equal(match.verdicts[0]?.status, "pass");
});

test("scorecard: waiver covers exact violation only, expiry restores the gate", () => {
  const raw = card({ score: 4.2 });
  const policy = {
    waivers: [{
      packageName: "widget",
      violation: "SCORECARD_AGGREGATE_BELOW_MIN" as const,
      justification: "vendored fork, upstream fix scheduled",
      author: "security@example.com",
      expiresAt: "2027-03-01T00:00:00Z",
    }],
  };
  const waived = evaluateScorecards(PKG, [entry(raw)], policy, { now: NOW });
  assert.equal(waived.verdicts[0]?.status, "waived");
  assert.equal(waived.verdicts[0]?.violations[0]?.waivedBy, "security@example.com");
  const expired = evaluateScorecards(PKG, [entry(raw)], policy, {
    now: new Date("2027-03-01T00:00:00Z"),
  });
  assert.equal(expired.verdicts[0]?.gating, true);
  assert.match(expired.verdicts[0]?.warnings.join(" ") ?? "", /expired/);
  // A waiver for a different violation does not cover this one.
  const wrong = evaluateScorecards(PKG, [entry(raw)], {
    waivers: [{ ...policy.waivers[0]!, violation: "SCORECARD_STALE" as const }],
  }, { now: NOW });
  assert.equal(wrong.verdicts[0]?.gating, true);
});

test("scorecard: missing-card waiver works and is named waived", () => {
  const result = evaluateScorecards(PKG, [], {
    waivers: [{
      packageName: "widget",
      violation: "SCORECARD_MISSING",
      justification: "internal package, no public repo to score",
      author: "platform@example.com",
      expiresAt: "2027-06-01T00:00:00Z",
    }],
  }, { now: NOW });
  assert.equal(result.verdicts[0]?.status, "waived");
  assert.equal(result.counts.gating, 0);
});

test("scorecard: newest card governs, same-date conflict fails closed, orphans listed", () => {
  const older = entry(card({ date: "2026-11-01", score: 3.0 }));
  const newer = entry(card({ date: "2026-12-15", score: 7.8 }));
  const result = evaluateScorecards(PKG, [older, newer], {}, { now: NOW });
  assert.equal(result.verdicts[0]?.aggregate, 7.8);
  assert.equal(result.verdicts[0]?.status, "pass");
  assert.throws(
    () => evaluateScorecards(PKG, [newer, entry(card({ score: 9.9 }))], {}, { now: NOW }),
    /conflicting scorecards for widget/,
  );
  const orphan = evaluateScorecards(PKG, [entry(), entry(card(), "ghost")], {}, { now: NOW });
  assert.equal(orphan.orphanEntries[0]?.packageName, "ghost");
  assert.match(renderScorecardGate(orphan), /orphan scorecard for ghost/);
});

test("scorecard: unknown check warns without gating (forward compatibility)", () => {
  const raw = card({
    checks: [
      { name: "Dangerous-Workflow", score: 10 },
      { name: "Vulnerabilities", score: 10 },
      { name: "Maintained", score: 9 },
      { name: "Some-Future-Check", score: 0 },
    ],
  });
  const result = evaluateScorecards(PKG, [entry(raw)], {}, { now: NOW });
  assert.equal(result.verdicts[0]?.status, "pass");
  assert.match(result.verdicts[0]?.warnings.join(" ") ?? "", /unknown check/);
});

test("scorecard: custom checkMinimums replace defaults entirely", () => {
  const raw = card({
    checks: [
      { name: "Dangerous-Workflow", score: 0 },
      { name: "Token-Permissions", score: 3 },
    ],
  });
  const result = evaluateScorecards(
    PKG, [entry(raw)], { checkMinimums: { "Token-Permissions": 5 } }, { now: NOW },
  );
  assert.deepEqual(
    result.verdicts[0]?.violations.map((v) => `${v.code}/${v.check}`),
    ["SCORECARD_CHECK_BELOW_MIN/Token-Permissions"],
  );
});

test("scorecard parse: three file shapes, malformed input fails closed", () => {
  const byMap = parseScorecardFile({ widget: card() });
  assert.equal(byMap.entries[0]?.packageName, "widget");
  const withPolicy = parseScorecardFile({
    policy: { minAggregate: 7, waivers: [] },
    scorecards: [{ package: "widget", expectedRepo: "acme/widget", scorecard: card() }],
  });
  assert.equal(withPolicy.policy.minAggregate, 7);
  assert.equal(withPolicy.entries[0]?.expectedRepo, "acme/widget");
  assert.throws(() => parseScorecardFile({}), /no scorecards/);
  assert.throws(() => parseScorecardFile([{ package: "w", scorecard: card({ score: 11 }) }]), /between 0 and 10/);
  assert.throws(
    () => parseScorecardFile([{ package: "w", scorecard: card({ checks: [{ name: "Maintained", score: 11 }] }) }]),
    /integer between -1 and 10/,
  );
  assert.throws(
    () => parseScorecardFile([{
      package: "w",
      scorecard: card({ checks: [{ name: "Maintained", score: 9 }, { name: "Maintained", score: 8 }] }),
    }]),
    /repeats check/,
  );
  assert.throws(
    () => parseScorecardFile({ policy: { waivers: [{ package: "w", violation: "SCORECARD_STALE", author: "a", expiresAt: "2027-01-01" }] }, scorecards: [] }),
    /justification/,
  );
  assert.throws(
    () => parseScorecardFile({
      policy: { waivers: [{ package: "w", violation: "SCORECARD_CHECK_BELOW_MIN", justification: "j", author: "a", expiresAt: "2027-01-01" }] },
      scorecards: [],
    }),
    /\.check is required/,
  );
});

test("CLI --scorecards: low aggregate turns exit 1, healthy card stays 0, malformed exits 2", async () => {
  const dir = mkdtempSync(join(tmpdir(), "scorecard-cli-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({
    name: "demo", version: "1.0.0", dependencies: { widget: "^1.2.3" },
  }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({
    name: "demo", version: "1.0.0", lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "1.0.0", dependencies: { widget: "^1.2.3" } },
      "node_modules/widget": {
        version: "1.2.3",
        resolved: "https://registry.npmjs.org/widget/-/widget-1.2.3.tgz",
        integrity: "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
      },
    },
  }));
  const run = async (file: string) => {
    let out = "";
    let err = "";
    const code = await runCli([dir, "--scorecards", file], {
      stdout: (t) => { out += t; },
      stderr: (t) => { err += t; },
      now: NOW,
    });
    return { code, out, err };
  };
  const good = join(dir, "good.json");
  writeFileSync(good, JSON.stringify([{ package: "widget", scorecard: card() }]));
  const goodRun = await run(good);
  assert.equal(goodRun.code, 0, goodRun.err);
  assert.match(goodRun.out, /scorecard gate: 1 package\(s\) evaluated, 1 pass/);

  const bad = join(dir, "bad.json");
  writeFileSync(bad, JSON.stringify([{ package: "widget", scorecard: card({ score: 3.1 }) }]));
  const badRun = await run(bad);
  assert.equal(badRun.code, 1);
  assert.match(badRun.out, /SCORECARD_AGGREGATE_BELOW_MIN/);

  const broken = join(dir, "broken.json");
  writeFileSync(broken, JSON.stringify([{ package: "widget", scorecard: { nope: true } }]));
  assert.equal((await run(broken)).code, 2);

  assert.throws(() => parseArgs(["--scorecards", "x.json", "--json"]), /human-report gate/);
  assert.throws(() => parseArgs(["--scorecards"]), /expects a path/);
});
