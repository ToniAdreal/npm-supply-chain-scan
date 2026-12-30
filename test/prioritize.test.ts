import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  parseArgs,
  parseEpssScores,
  parseKevCatalog,
  prioritizeFindings,
  renderPrioritization,
  runCli,
  type AdvisoryMatch,
} from "../src/index.js";

const NOW = new Date("2026-12-30T00:00:00Z");
const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

function match(
  packageName: string,
  advisoryId: string,
  aliases: string[],
  severity: AdvisoryMatch["severity"] = "high",
): AdvisoryMatch {
  return {
    advisoryId,
    aliases,
    packageName,
    version: "1.0.0",
    affectedSpan: ">=0 <1.2.3",
    fixedVersion: "1.2.3",
    severity,
  };
}

test("prioritize: KEV ransomware and overdue outrank high EPSS, which outranks severity alone", () => {
  const result = prioritizeFindings(
    [
      match("plain-high", "GHSA-plain", ["CVE-2026-0001"]),
      match("likely", "GHSA-likely", ["CVE-2026-0002"]),
      match("exploited", "GHSA-exploited", ["CVE-2026-0003"], "low"),
      match("ransom", "GHSA-ransom", ["CVE-2026-0004"], "medium"),
      match("quiet", "GHSA-quiet", ["CVE-2026-0005"], "low"),
    ],
    {
      now: NOW,
      epss: parseEpssScores({
        data: [
          { cve: "CVE-2026-0002", epss: "0.90000", percentile: "0.99000", date: "2026-12-29" },
          { cve: "CVE-2026-0005", epss: "0.00100", percentile: "0.10000" },
        ],
      }),
      kev: parseKevCatalog({
        vulnerabilities: [
          {
            cveID: "CVE-2026-0003",
            dateAdded: "2026-12-01",
            dueDate: "2026-12-20",
            knownRansomwareCampaignUse: "Unknown",
          },
          {
            cveID: "CVE-2026-0004",
            dateAdded: "2026-12-10",
            dueDate: "2027-01-10",
            knownRansomwareCampaignUse: "Known",
          },
        ],
      }),
    },
  );
  assert.deepEqual(
    result.queue.map((f) => [f.packageName, f.tier]),
    [
      ["ransom", "P0"], // within P0, higher composite score first
      ["exploited", "P0"], // KEV overdue beats its low severity
      ["likely", "P1"], // EPSS 0.9
      ["plain-high", "P2"], // unscored high stays at the severity baseline
      ["quiet", "P3"],
    ],
  );
  assert.deepEqual(result.counts, { P0: 2, P1: 1, P2: 1, P3: 1 });
  // Scores are recomputed from the documented composite, not copied.
  const likely = result.queue.find((f) => f.packageName === "likely");
  assert.equal(likely?.score, 40 + 0.9 * 40);
  assert.equal(likely?.slaDueAt, "2027-01-06T00:00:00.000Z"); // P1 = 7 days
  const exploited = result.queue.find((f) => f.packageName === "exploited");
  assert.equal(exploited?.kevOverdue, true);
  assert.match(exploited?.reasons.join("; ") ?? "", /KEV due date 2026-12-20 has passed/);
  assert.deepEqual(result.unscoredCves, ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0004"]);
});

test("prioritize: KEV listing alone is P1 and EPSS thresholds are inclusive", () => {
  const result = prioritizeFindings(
    [
      match("kev-only", "GHSA-a", ["CVE-2026-0010"], "low"),
      match("half", "GHSA-b", ["CVE-2026-0011"], "low"),
      match("tenth", "GHSA-c", ["CVE-2026-0012"], "low"),
      match("below", "GHSA-d", ["CVE-2026-0013"], "low"),
    ],
    {
      now: NOW,
      epss: [
        { cve: "CVE-2026-0011", epss: 0.5 },
        { cve: "CVE-2026-0012", epss: 0.1 },
        { cve: "CVE-2026-0013", epss: 0.099 },
      ],
      kev: [{ cve: "CVE-2026-0010", dueDate: "2027-02-01", knownRansomwareCampaignUse: false }],
    },
  );
  assert.deepEqual(
    Object.fromEntries(result.queue.map((f) => [f.packageName, f.tier])),
    { "kev-only": "P1", half: "P1", tenth: "P2", below: "P3" },
  );
});

test("prioritize: no-CVE advisories and duplicates are accounted, never dropped or double-counted", () => {
  const dup = match("vuln", "GHSA-only", []);
  const result = prioritizeFindings([dup, { ...dup }, match("other", "CVE-2026-0020", [])], {
    now: NOW,
    epss: [],
  });
  assert.equal(result.queue.length, 2);
  assert.equal(result.findingsWithoutCve, 1);
  assert.deepEqual(result.unscoredCves, ["CVE-2026-0020"]);
  const text = renderPrioritization(result);
  assert.match(text, /no CVE id, so EPSS\/KEV enrichment could not apply/);
  assert.match(text, /unknown exploitation probability, not zero/);
});

test("prioritize: highest EPSS among a finding's CVEs wins and names its CVE", () => {
  const result = prioritizeFindings(
    [match("multi", "GHSA-multi", ["cve-2026-0030", "CVE-2026-0031"])],
    {
      now: NOW,
      epss: [
        { cve: "CVE-2026-0030", epss: 0.2 },
        { cve: "CVE-2026-0031", epss: 0.7, percentile: 0.95 },
      ],
    },
  );
  assert.equal(result.queue[0]?.epss, 0.7);
  assert.equal(result.queue[0]?.epssCve, "CVE-2026-0031");
  assert.deepEqual(result.queue[0]?.cves, ["CVE-2026-0030", "CVE-2026-0031"]);
});

test("parseEpssScores: FIRST shape, bare array, and CVE map; conflicts fail closed", () => {
  assert.deepEqual(
    parseEpssScores([{ cve: "cve-2026-0040", epss: 0.25 }]),
    [{ cve: "CVE-2026-0040", epss: 0.25 }],
  );
  assert.deepEqual(parseEpssScores({ "CVE-2026-0041": { epss: "0.5", percentile: "0.9" } }), [
    { cve: "CVE-2026-0041", epss: 0.5, percentile: 0.9 },
  ]);
  assert.throws(
    () => parseEpssScores([{ cve: "CVE-2026-0042", epss: 1.5 }]),
    /must be a number in \[0, 1\]/,
  );
  assert.throws(
    () =>
      parseEpssScores([
        { cve: "CVE-2026-0043", epss: 0.1 },
        { cve: "CVE-2026-0043", epss: 0.9 },
      ]),
    /conflicting EPSS scores/,
  );
  assert.throws(() => parseEpssScores([{ cve: "GHSA-x", epss: 0.1 }]), /malformed CVE id/);
  assert.throws(
    () => parseEpssScores([{ cve: "CVE-2026-0044", epss: 0.1, date: "2026-02-30" }]),
    /not a real calendar date/,
  );
});

test("parseKevCatalog: CISA shape parses; unknown ransomware values fail closed", () => {
  const entries = parseKevCatalog({
    vulnerabilities: [
      {
        cveID: "CVE-2026-0050",
        dateAdded: "2026-12-01",
        dueDate: "2026-12-22",
        knownRansomwareCampaignUse: "Known",
        vulnerabilityName: "Example flaw",
        requiredAction: "Apply mitigations",
      },
    ],
  });
  assert.equal(entries[0]?.knownRansomwareCampaignUse, true);
  assert.equal(entries[0]?.vulnerabilityName, "Example flaw");
  assert.throws(
    () =>
      parseKevCatalog([
        { cveID: "CVE-2026-0051", knownRansomwareCampaignUse: "Maybe" },
      ]),
    /must be "Known" or "Unknown"/,
  );
  assert.throws(() => parseKevCatalog({ nope: [] }), /vulnerabilities array/);
});

test("CLI --epss/--kev: appends the queue, gates as before, rejects bad combinations", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-prioritize-"));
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
  const epss = join(dir, "epss.json");
  writeFileSync(
    epss,
    JSON.stringify({ data: [{ cve: "CVE-2026-0060", epss: "0.85000", percentile: "0.98000" }] }),
  );
  const kev = join(dir, "kev.json");
  writeFileSync(
    kev,
    JSON.stringify({
      vulnerabilities: [
        {
          cveID: "CVE-2026-0060",
          dateAdded: "2026-12-15",
          dueDate: "2027-01-05",
          knownRansomwareCampaignUse: "Known",
        },
      ],
    }),
  );

  let out = "";
  const code = await runCli([dir, "--advisories", advisories, "--epss", epss, "--kev", kev], {
    stdout: (t) => (out += t),
    stderr: () => {},
    now: NOW,
  });
  assert.equal(code, 1, "high known-vulnerability finding still trips the gate");
  assert.match(out, /prioritized remediation queue: 1 finding\(s\) \(P0 1/);
  assert.match(out, /\[P0\] vuln@1\.0\.0 GHSA-test-0001/);
  assert.match(out, /known ransomware campaign use/);
  assert.match(out, /EPSS 0\.850 for CVE-2026-0060/);

  assert.throws(() => parseArgs([dir, "--epss", epss]), /need --advisories/);
  assert.throws(
    () => parseArgs([dir, "--advisories", advisories, "--kev", kev, "--json"]),
    /human-report queue/,
  );
  assert.throws(
    () => parseArgs([dir, "--advisories", advisories, "--kev", kev, "--sbom"]),
    /cannot be combined with --sbom/,
  );

  // Malformed enrichment fails closed with exit 2 and no report.
  const bad = join(dir, "bad-epss.json");
  writeFileSync(bad, JSON.stringify([{ cve: "CVE-2026-0060", epss: 7 }]));
  let badOut = "";
  let badErr = "";
  const badCode = await runCli([dir, "--advisories", advisories, "--epss", bad], {
    stdout: (t) => (badOut += t),
    stderr: (t) => (badErr += t),
    now: NOW,
  });
  assert.equal(badCode, 2);
  assert.equal(badOut, "");
  assert.match(badErr, /must be a number in \[0, 1\]/);
});
