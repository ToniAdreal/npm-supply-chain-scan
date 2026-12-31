import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  applyVexToQueue,
  draftVexStatements,
  evaluateVex,
  parseArgs,
  parseVexStatements,
  prioritizeFindings,
  renderVexDocument,
  renderVexEvaluation,
  runCli,
  vexMatchKey,
  type AdvisoryMatch,
  type VexStatement,
} from "../src/index.js";

const NOW = new Date("2026-12-31T00:00:00Z");
const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

function match(
  packageName = "vuln",
  advisoryId = "GHSA-test-0001",
  aliases: string[] = ["CVE-2026-0060"],
): AdvisoryMatch {
  return {
    advisoryId,
    aliases,
    packageName,
    version: "1.0.0",
    affectedSpan: ">=0 <1.2.3",
    fixedVersion: "1.2.3",
    severity: "high",
  };
}

function stmt(
  overrides: { [K in keyof VexStatement]?: VexStatement[K] | undefined } = {},
): VexStatement {
  const base: VexStatement = {
    vulnerabilityId: "GHSA-test-0001",
    packageName: "vuln",
    version: "1.0.0",
    status: "not_affected",
    justification: "vulnerable_code_not_in_execute_path",
    impactStatement: "the parser entry point is never imported",
    author: "analyst@example.com",
    timestamp: "2026-12-01T00:00:00Z",
    expiresAt: "2027-03-01T00:00:00Z",
  };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) delete base[key as keyof VexStatement];
    else (base as unknown as Record<string, unknown>)[key] = value;
  }
  return base;
}

test("vex parse: not_affected without justification fails closed, unknown codes too", () => {
  const noJustification = stmt();
  delete noJustification.justification;
  assert.throws(() => parseVexStatements([noJustification]), /without a justification code/);
  assert.throws(
    () => parseVexStatements([stmt({ justification: "trust_me" as never })]),
    /not a known VEX code/,
  );
  assert.throws(
    () => parseVexStatements([stmt({ status: "affected" })]),
    /justification is not_affected-only/,
  );
  assert.throws(() => parseVexStatements([stmt({ author: " " })]), /non-empty string `author`/);
  assert.throws(
    () => parseVexStatements([stmt({ expiresAt: "2026-11-01T00:00:00Z" })]),
    /expiresAt must be after timestamp/,
  );
  assert.throws(() => parseVexStatements({ nope: true }), /OpenVEX document/);
});

test("vex parse: OpenVEX document with scoped purl, doc-level author, extensions", () => {
  const parsed = parseVexStatements({
    "@context": "https://openvex.dev/ns/v0.2.0",
    author: "team@example.com",
    timestamp: "2026-12-01T00:00:00Z",
    statements: [
      {
        vulnerability: { name: "CVE-2026-0060" },
        products: [{ "@id": "pkg:npm/%40scope/vuln@1.0.0" }, { "@id": "pkg:npm/other@2.0.0" }],
        status: "not_affected",
        justification: "component_not_present",
        impact_statement: "not shipped",
        "x-expires-at": "2027-03-01T00:00:00Z",
      },
    ],
  });
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0]?.packageName, "@scope/vuln");
  assert.equal(parsed[0]?.version, "1.0.0");
  assert.equal(parsed[0]?.author, "team@example.com");
  assert.equal(parsed[0]?.expiresAt, "2027-03-01T00:00:00.000Z");
  assert.equal(parsed[1]?.packageName, "other");
  assert.throws(
    () =>
      parseVexStatements({
        author: "a",
        timestamp: "2026-12-01T00:00:00Z",
        statements: [
          {
            vulnerability: { name: "CVE-2026-0060" },
            products: [{ "@id": "pkg:pypi/vuln@1.0.0" }],
            status: "affected",
          },
        ],
      }),
    /not an npm purl/,
  );
});

test("vex evaluate: current justified not_affected suppresses and is named", () => {
  const result = evaluateVex([match()], [stmt()], { now: NOW });
  assert.equal(result.counts.gating, 0);
  assert.equal(result.counts.suppressedByVex, 1);
  const d = result.dispositions[0];
  assert.equal(d?.gating, false);
  assert.deepEqual(d?.suppressedBy, ["vex"]);
  assert.match(d?.reasons.join(" ") ?? "", /vulnerable_code_not_in_execute_path/);
  assert.match(renderVexEvaluation(result), /\[suppressed \(vex\)\] vuln@1\.0\.0 GHSA-test-0001/);
});

test("vex evaluate: expired statement restores the alert, expiry instant included", () => {
  const expired = evaluateVex([match()], [stmt({ expiresAt: "2026-12-15T00:00:00Z" })], { now: NOW });
  assert.equal(expired.dispositions[0]?.gating, true);
  assert.deepEqual(expired.dispositions[0]?.alerts, ["VEX_EXPIRED"]);
  assert.match(expired.dispositions[0]?.reasons.join(" ") ?? "", /alert restored/);
  // Boundary: now == expiresAt is already expired; one ms before still holds.
  const atExpiry = evaluateVex([match()], [stmt({ expiresAt: NOW.toISOString() })], { now: NOW });
  assert.equal(atExpiry.dispositions[0]?.gating, true);
  const justBefore = evaluateVex(
    [match()],
    [stmt({ expiresAt: new Date(NOW.getTime() + 1).toISOString() })],
    { now: NOW },
  );
  assert.equal(justBefore.dispositions[0]?.gating, false);
});

test("vex evaluate: KEV-listed CVE cannot be silenced by not_affected", () => {
  const result = evaluateVex([match()], [stmt()], {
    now: NOW,
    kev: [{ cve: "CVE-2026-0060", knownRansomwareCampaignUse: true }],
  });
  assert.equal(result.dispositions[0]?.gating, true);
  assert.deepEqual(result.dispositions[0]?.alerts, ["VEX_KEV_CONFLICT"]);
  assert.match(result.dispositions[0]?.reasons.join(" ") ?? "", /never suppressed silently/);
  // Same statement without KEV knowledge suppresses: the conflict is KEV's.
  assert.equal(evaluateVex([match()], [stmt()], { now: NOW }).dispositions[0]?.gating, false);
});

test("vex evaluate: under_investigation gates, overdue past budget is named", () => {
  const fresh = evaluateVex(
    [match()],
    [stmt({ status: "under_investigation", justification: undefined, timestamp: "2026-12-20T00:00:00Z", expiresAt: undefined })],
    { now: NOW },
  );
  assert.equal(fresh.dispositions[0]?.gating, true);
  assert.deepEqual(fresh.dispositions[0]?.alerts, []);
  const stale = evaluateVex(
    [match()],
    [stmt({ status: "under_investigation", justification: undefined, timestamp: "2026-11-01T00:00:00Z", expiresAt: undefined })],
    { now: NOW },
  );
  assert.deepEqual(stale.dispositions[0]?.alerts, ["VEX_INVESTIGATION_OVERDUE"]);
  // Exactly at the 30-day budget is not yet overdue.
  const atBudget = evaluateVex(
    [match()],
    [stmt({ status: "under_investigation", justification: undefined, timestamp: "2026-12-01T00:00:00Z", expiresAt: undefined })],
    { now: NOW },
  );
  assert.deepEqual(atBudget.dispositions[0]?.alerts, []);
});

test("vex evaluate: affected gates confirmed, fixed-but-matched contradicts", () => {
  const affected = evaluateVex(
    [match()],
    [stmt({ status: "affected", justification: undefined, actionStatement: "upgrade in sprint 12" })],
    { now: NOW },
  );
  assert.equal(affected.dispositions[0]?.gating, true);
  assert.match(affected.dispositions[0]?.reasons.join(" ") ?? "", /affected confirmed/);
  const fixed = evaluateVex([match()], [stmt({ status: "fixed", justification: undefined })], { now: NOW });
  assert.equal(fixed.dispositions[0]?.gating, true);
  assert.deepEqual(fixed.dispositions[0]?.alerts, ["VEX_FIXED_BUT_MATCHED"]);
});

test("vex evaluate: newest statement governs, same-time disagreement fails closed", () => {
  const superseded = evaluateVex(
    [match()],
    [
      stmt({ timestamp: "2026-11-01T00:00:00Z", expiresAt: "2027-06-01T00:00:00Z" }),
      stmt({ status: "affected", justification: undefined, timestamp: "2026-12-20T00:00:00Z", expiresAt: undefined }),
    ],
    { now: NOW },
  );
  assert.equal(superseded.dispositions[0]?.status, "affected");
  assert.equal(superseded.dispositions[0]?.gating, true);
  const conflict = evaluateVex(
    [match()],
    [stmt(), stmt({ status: "affected", justification: undefined })],
    { now: NOW },
  );
  assert.equal(conflict.dispositions[0]?.gating, true);
  assert.deepEqual(conflict.dispositions[0]?.alerts, ["VEX_STATEMENT_CONFLICT"]);
});

test("vex evaluate: alias matching, versionless scope, orphans, uncovered", () => {
  const byAlias = evaluateVex([match()], [stmt({ vulnerabilityId: "cve-2026-0060" })], { now: NOW });
  assert.equal(byAlias.dispositions[0]?.gating, false);
  const versionless = stmt();
  delete versionless.version;
  assert.equal(evaluateVex([match()], [versionless], { now: NOW }).dispositions[0]?.gating, false);
  const wrongVersion = evaluateVex([match()], [stmt({ version: "9.9.9" })], { now: NOW });
  assert.equal(wrongVersion.counts.uncovered, 1);
  assert.equal(wrongVersion.orphanStatements.length, 1);
  assert.match(renderVexEvaluation(wrongVersion), /\[orphan\] vuln@9\.9\.9/);
});

test("vex evaluate: future-dated statement is not yet effective", () => {
  const result = evaluateVex(
    [match()],
    [stmt({ timestamp: "2027-01-15T00:00:00Z", expiresAt: "2027-06-01T00:00:00Z" })],
    { now: NOW },
  );
  assert.equal(result.dispositions[0]?.gating, true);
  assert.deepEqual(result.dispositions[0]?.alerts, ["VEX_NOT_YET_EFFECTIVE"]);
});

test("vex evaluate: baseline combination order names both suppressors, alerts stand", () => {
  const key = vexMatchKey(match());
  const both = evaluateVex([match()], [stmt()], { now: NOW, baselineKeys: new Set([key]) });
  assert.deepEqual(both.dispositions[0]?.suppressedBy, ["vex", "baseline"]);
  const expiredButBaselined = evaluateVex(
    [match()],
    [stmt({ expiresAt: "2026-12-15T00:00:00Z" })],
    { now: NOW, baselineKeys: new Set([key]) },
  );
  assert.equal(expiredButBaselined.dispositions[0]?.gating, false);
  assert.deepEqual(expiredButBaselined.dispositions[0]?.suppressedBy, ["baseline"]);
  assert.deepEqual(expiredButBaselined.dispositions[0]?.alerts, ["VEX_EXPIRED"]);
});

test("vex draft + export: drafts are under_investigation, round-trip is lossless", () => {
  const drafts = draftVexStatements([match(), match("other", "GHSA-test-0002", [])], {
    author: "analyst@example.com",
    now: NOW,
  });
  assert.equal(drafts.length, 2);
  assert.ok(drafts.every((d) => d.status === "under_investigation"));
  assert.equal(drafts[0]?.expiresAt, "2027-01-30T00:00:00.000Z");
  const judged = [stmt(), ...drafts];
  const roundTripped = parseVexStatements(
    JSON.parse(renderVexDocument(judged, { author: "analyst@example.com", now: NOW })),
  );
  const normalize = (s: VexStatement) => ({
    ...s,
    timestamp: new Date(s.timestamp).toISOString(),
    ...(s.expiresAt ? { expiresAt: new Date(s.expiresAt).toISOString() } : {}),
  });
  assert.deepEqual(roundTripped.map(normalize), judged.map(normalize));
  assert.throws(() => draftVexStatements([match()], { author: " " }), /needs an author/);
});

test("vex queue: suppressed leaves, overdue investigation bumps a tier", () => {
  const quiet = match("quiet", "GHSA-test-0002", ["CVE-2026-0061"]);
  quiet.severity = "low";
  const prioritized = prioritizeFindings([match(), quiet], { now: NOW });
  assert.equal(prioritized.queue.length, 2);
  const evaluation = evaluateVex(
    [match(), quiet],
    [
      stmt(),
      stmt({
        vulnerabilityId: "GHSA-test-0002",
        packageName: "quiet",
        status: "under_investigation",
        justification: undefined,
        timestamp: "2026-11-01T00:00:00Z",
        expiresAt: undefined,
      }),
    ],
    { now: NOW },
  );
  const queue = applyVexToQueue(prioritized, evaluation, { now: NOW });
  assert.equal(queue.queue.length, 1);
  assert.equal(queue.queue[0]?.packageName, "quiet");
  assert.equal(queue.queue[0]?.tier, "P2", "P3 bumped one tier for overdue investigation");
  assert.match(queue.queue[0]?.reasons.join(" ") ?? "", /VEX governance escalated P3 -> P2/);
});

function cliFixture(): { dir: string; advisories: string } {
  const dir = mkdtempSync(join(tmpdir(), "nss-vex-"));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "demo", version: "0.0.0", dependencies: { vuln: "^1.0.0" } }),
  );
  writeFileSync(
    join(dir, "package-lock.json"),
    JSON.stringify({
      name: "demo",
      lockfileVersion: 3,
      packages: {
        "": { name: "demo", version: "0.0.0", dependencies: { vuln: "^1.0.0" } },
        "node_modules/vuln": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/vuln/-/vuln-1.0.0.tgz",
          integrity: SHA,
        },
      },
    }),
  );
  const advisories = join(dir, "osv.json");
  writeFileSync(
    advisories,
    JSON.stringify([
      {
        id: "GHSA-test-0001",
        aliases: ["CVE-2026-0060"],
        summary: "Prototype pollution in vuln",
        database_specific: { severity: "HIGH" },
        affected: [
          {
            package: { ecosystem: "npm", name: "vuln" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }] }],
          },
        ],
      },
    ]),
  );
  return { dir, advisories };
}

test("CLI --vex: justified not_affected turns the gate off, expired keeps it on", async () => {
  const { dir, advisories } = cliFixture();
  const vex = join(dir, "vex.json");
  writeFileSync(vex, renderVexDocument([stmt()], { author: "analyst@example.com", now: NOW }));
  let out = "";
  const code = await runCli([dir, "--advisories", advisories, "--vex", vex], {
    stdout: (t) => (out += t),
    stderr: () => {},
    now: NOW,
  });
  assert.equal(code, 0, "suppressed known-vulnerability finding no longer gates");
  assert.match(out, /VEX governance: 1 advisory match\(es\), 0 gating, 1 suppressed by VEX/);
  assert.match(out, /\[suppressed \(vex\)\] vuln@1\.0\.0 GHSA-test-0001 — not_affected/);

  writeFileSync(
    vex,
    renderVexDocument([stmt({ expiresAt: "2026-12-15T00:00:00Z" })], {
      author: "analyst@example.com",
      now: NOW,
    }),
  );
  let expiredOut = "";
  const expiredCode = await runCli([dir, "--advisories", advisories, "--vex", vex], {
    stdout: (t) => (expiredOut += t),
    stderr: () => {},
    now: NOW,
  });
  assert.equal(expiredCode, 1, "expired suppression restores the gate");
  assert.match(expiredOut, /VEX_EXPIRED/);
});

test("CLI --write-vex: drafts merge without clobbering analyst judgments", async () => {
  const { dir, advisories } = cliFixture();
  const vex = join(dir, "vex.json");
  let out = "";
  const code = await runCli(
    [dir, "--advisories", advisories, "--write-vex", vex, "--vex-author", "analyst@example.com"],
    { stdout: (t) => (out += t), stderr: () => {}, now: NOW },
  );
  assert.equal(code, 0);
  assert.match(out, /1 statement\(s\) \(0 preserved, 1 new under_investigation draft\(s\)\)/);
  const drafted = parseVexStatements(JSON.parse(readFileSync(vex, "utf8")));
  assert.equal(drafted[0]?.status, "under_investigation");
  assert.equal(drafted[0]?.author, "analyst@example.com");

  // Analyst judges it; a second draft run preserves the judgment verbatim.
  writeFileSync(vex, renderVexDocument([stmt()], { author: "analyst@example.com", now: NOW }));
  let out2 = "";
  const code2 = await runCli(
    [dir, "--advisories", advisories, "--write-vex", vex, "--vex-author", "analyst@example.com"],
    { stdout: (t) => (out2 += t), stderr: () => {}, now: NOW },
  );
  assert.equal(code2, 0);
  assert.match(out2, /1 statement\(s\) \(1 preserved, 0 new/);
  assert.equal(parseVexStatements(JSON.parse(readFileSync(vex, "utf8")))[0]?.status, "not_affected");

  assert.throws(() => parseArgs([dir, "--vex", vex]), /need --advisories/);
  assert.throws(
    () => parseArgs([dir, "--advisories", advisories, "--write-vex", vex]),
    /needs --vex-author/,
  );
  assert.throws(
    () => parseArgs([dir, "--advisories", advisories, "--vex", vex, "--json"]),
    /human-report modes/,
  );
  // Malformed VEX fails closed with exit 2 and no report.
  const bad = join(dir, "bad-vex.json");
  const unjustified = stmt();
  delete unjustified.justification;
  writeFileSync(bad, JSON.stringify([unjustified]));
  let badOut = "";
  let badErr = "";
  const badCode = await runCli([dir, "--advisories", advisories, "--vex", bad], {
    stdout: (t) => (badOut += t),
    stderr: (t) => (badErr += t),
    now: NOW,
  });
  assert.equal(badCode, 2);
  assert.equal(badOut, "");
  assert.match(badErr, /without a justification code/);
});
