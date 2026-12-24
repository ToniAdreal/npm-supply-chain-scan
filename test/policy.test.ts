import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluateLicense,
  exitCodeFor,
  normalizeRepositoryRef,
  parseLicensePolicy,
  runCli,
  scanProject,
  type ScanInput,
} from "../src/index.js";

const NOW = new Date("2026-12-20T00:00:00Z");
const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

function lockV3(packages: Record<string, Record<string, unknown>>): unknown {
  return { name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, ...packages } };
}

function reg(name: string, version = "1.0.0"): Record<string, unknown> {
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    integrity: SHA,
  };
}

function scan(input: ScanInput) {
  return scanProject({ ...input, options: { now: NOW, ...(input.options ?? {}) } });
}

test("provenance: required attestation flags missing signals, attested packages pass, opt-in only", () => {
  const lockfile = lockV3({
    "node_modules/attested": reg("attested"),
    "node_modules/unattested-pkg": reg("unattested-pkg"),
    "node_modules/no-meta": reg("no-meta"),
  });
  const metadata = {
    attested: {
      repository: "https://github.com/x/attested",
      provenance: { attested: true, publisher: "GitHub Actions", sourceRepository: "https://github.com/x/attested" },
    },
    "unattested-pkg": { repository: "https://github.com/x/unattested-pkg", provenance: null },
  };
  const required = scan({ lockfile, metadata, options: { requireProvenance: true } });
  assert.deepEqual(
    required.findings.map((f) => `${f.ruleId}:${f.packageName}:${f.severity}`).sort(),
    ["missing-provenance:no-meta:medium", "missing-provenance:unattested-pkg:medium"],
  );
  // Without the requirement, absent provenance is not a finding.
  const relaxed = scan({ lockfile, metadata });
  assert.equal(relaxed.findings.filter((f) => f.ruleId === "missing-provenance").length, 0);
  // The policy file can carry the requirement instead of the option.
  const viaPolicy = scan({
    lockfile,
    metadata,
    options: { licensePolicy: { requireProvenance: true } },
  });
  assert.equal(viaPolicy.findings.filter((f) => f.ruleId === "missing-provenance").length, 2);
});

test("provenance-mismatch: attestation source differing from the declared repository is high; URL spellings of the same repo pass", () => {
  const report = scan({
    lockfile: lockV3({
      "node_modules/swapped": reg("swapped"),
      "node_modules/aligned-pkg": reg("same"),
    }),
    metadata: {
      swapped: {
        repository: "https://github.com/victim/swapped",
        provenance: {
          attested: true,
          publisher: "attacker-ci",
          sourceRepository: "https://github.com/attacker/swapped",
        },
      },
      "aligned-pkg": {
        repository: "git+https://github.com/X/Aligned-Pkg.git",
        provenance: { attested: true, sourceRepository: "git@github.com:x/aligned-pkg.git" },
      },
    },
    options: { requireProvenance: true },
  });
  assert.deepEqual(
    report.findings.map((f) => `${f.ruleId}:${f.packageName}:${f.severity}`),
    ["provenance-mismatch:swapped:high"],
  );
  const evidence = report.findings[0]?.evidence ?? "";
  assert.match(evidence, /attestation source: https:\/\/github\.com\/attacker\/swapped/);
  assert.match(evidence, /declared repository: https:\/\/github\.com\/victim\/swapped/);
  assert.match(evidence, /publisher: attacker-ci/);
  assert.equal(exitCodeFor(report), 1);
});

test("normalizeRepositoryRef: git+, ssh, scp-like, and .git spellings collapse; non-references are undefined", () => {
  assert.equal(normalizeRepositoryRef("git+https://github.com/X/Y.git"), "github.com/x/y");
  assert.equal(normalizeRepositoryRef("git@github.com:x/y.git"), "github.com/x/y");
  assert.equal(normalizeRepositoryRef("ssh://git@github.com/x/y/"), "github.com/x/y");
  assert.equal(normalizeRepositoryRef("https://github.com/x/y"), "github.com/x/y");
  assert.equal(normalizeRepositoryRef("not-a-repo"), undefined);
  assert.equal(normalizeRepositoryRef(""), undefined);
});

test("SPDX OR: one allowed branch passes even when the other branch is denied, and copyleft is avoidable", () => {
  const verdict = evaluateLicense("(MIT OR GPL-3.0-only)", { deny: ["GPL-3.0-only"] });
  assert.equal(verdict.status, "allowed");
  assert.deepEqual(verdict.unavoidableCopyleft, []);
  assert.deepEqual(verdict.licenses, ["MIT", "GPL-3.0-only"]);
  // Allow-list form: the Apache branch is choosable, the GPL branch is not.
  assert.equal(
    evaluateLicense("(GPL-3.0-only OR Apache-2.0)", { allow: ["MIT", "Apache-2.0"] }).status,
    "allowed",
  );
  // No choosable branch: denied.
  assert.equal(
    evaluateLicense("(GPL-3.0-only OR AGPL-3.0-only)", { deny: ["GPL-3.0-only", "AGPL-3.0-only"] }).status,
    "denied",
  );
});

test("SPDX AND: every term applies, so one denied term denies the whole expression", () => {
  const verdict = evaluateLicense("MIT AND GPL-3.0-only", { deny: ["GPL-3.0-only"] });
  assert.equal(verdict.status, "denied");
  assert.deepEqual(verdict.unavoidableCopyleft, ["GPL-3.0-only"]);
  assert.match(verdict.reasons.join("; "), /GPL-3\.0-only is on the policy deny list/);
  assert.equal(evaluateLicense("MIT AND Apache-2.0", { allow: ["MIT", "Apache-2.0"] }).status, "allowed");
  // AND binds tighter than OR: MIT OR (Apache AND GPL-denied) still passes via MIT.
  assert.equal(
    evaluateLicense("MIT OR Apache-2.0 AND GPL-3.0-only", { deny: ["GPL-3.0-only"] }).status,
    "allowed",
  );
});

test("license policy: allow-list, copyleft deny with explicit-allow escape, and unknown actions", () => {
  assert.equal(evaluateLicense("Apache-2.0", { allow: ["MIT"] }).status, "denied");
  assert.equal(evaluateLicense("MPL-2.0", { copyleft: "deny" }).status, "denied");
  assert.equal(evaluateLicense("MPL-2.0", { copyleft: "deny", allow: ["MPL-2.0"] }).status, "allowed");
  assert.equal(evaluateLicense("MPL-2.0", {}).status, "allowed"); // warn is the default
  assert.deepEqual(evaluateLicense("MPL-2.0", {}).unavoidableCopyleft, ["MPL-2.0"]);

  const unknown = evaluateLicense("SomeCustomLicense-1.0", {});
  assert.equal(unknown.status, "unknown");
  assert.deepEqual(unknown.unknownLicenses, ["SomeCustomLicense-1.0"]);
  assert.equal(evaluateLicense("SomeCustomLicense-1.0", { unknown: "deny" }).status, "denied");
  assert.equal(evaluateLicense("SomeCustomLicense-1.0", { unknown: "allow" }).status, "allowed");
  // An unknown branch does not poison an OR with a known allowed branch.
  assert.equal(evaluateLicense("(SomeCustomLicense-1.0 OR MIT)", {}).status, "allowed");
});

test("SPDX subset boundaries: unparseable expressions are unknown, never allowed by default", () => {
  for (const expr of ["SEE LICENSE IN LICENSE.txt", "MIT AND", "(MIT OR Apache-2.0", "MIT WITH Classpath-exception-2.0", ""]) {
    const verdict = evaluateLicense(expr, {});
    assert.equal(verdict.status, "unknown", expr);
    assert.match(verdict.reasons.join("; "), /not a parseable SPDX expression/);
  }
  // Lowercase ids are not SPDX ids; "mit" is an unrecognized license, named as such.
  const lower = evaluateLicense("mit", {});
  assert.equal(lower.status, "unknown");
  assert.deepEqual(lower.unknownLicenses, ["mit"]);
});

test("scan license gate: denied license is high and trips the exit code; unknown and copyleft are named", () => {
  const report = scan({
    lockfile: lockV3({
      "node_modules/gpl-pkg": reg("gpl-pkg"),
      "node_modules/mystery": reg("mystery"),
      "node_modules/mpl-pkg": reg("mpl-pkg"),
      "node_modules/dual": reg("dual"),
      "node_modules/no-license": reg("no-license"),
      "node_modules/mit-pkg": reg("mit-pkg"),
    }),
    metadata: {
      "gpl-pkg": { repository: "https://github.com/x/gpl", license: "GPL-3.0-only" },
      mystery: { repository: "https://github.com/x/mystery", license: "SomeCustomLicense-1.0" },
      "mpl-pkg": { repository: "https://github.com/x/mpl", license: "MPL-2.0" },
      dual: { repository: "https://github.com/x/dual", license: "(MIT OR GPL-3.0-only)" },
      "no-license": { repository: "https://github.com/x/none", license: null },
      "mit-pkg": { repository: "https://github.com/x/mit", license: "MIT" },
    },
    options: { licensePolicy: { deny: ["GPL-3.0-only"] } },
  });
  assert.deepEqual(
    report.findings.map((f) => `${f.ruleId}:${f.packageName}:${f.severity}`).sort(),
    [
      "license-copyleft:mpl-pkg:low",
      "license-denied:gpl-pkg:high",
      "license-unknown:mystery:medium",
      "license-unknown:no-license:medium",
    ],
  );
  const denied = report.findings.find((f) => f.ruleId === "license-denied");
  assert.match(denied?.evidence ?? "", /license: GPL-3\.0-only — GPL-3\.0-only is on the policy deny list/);
  const unknown = report.findings.find((f) => f.packageName === "mystery");
  assert.match(unknown?.evidence ?? "", /SomeCustomLicense-1\.0 is not a recognized SPDX license id/);
  assert.equal(exitCodeFor(report), 1);
});

test("scan license gate: installed package.json license forms are read; no policy means no license findings", () => {
  const input: ScanInput = {
    lockfile: lockV3({
      "node_modules/object-form": reg("object-form"),
      "node_modules/array-form": reg("array-form"),
    }),
    installedPackages: {
      "object-form": { name: "object-form", license: { type: "GPL-3.0-only" }, repository: "https://github.com/x/a" },
      "array-form": {
        name: "array-form",
        licenses: [{ type: "MIT" }, { type: "GPL-3.0-only" }],
        repository: "https://github.com/x/b",
      },
    },
  };
  const gated = scan({ ...input, options: { licensePolicy: { deny: ["GPL-3.0-only"] } } });
  // Object form is denied; the legacy licenses array is an OR choice, so MIT saves it.
  assert.deepEqual(
    gated.findings.map((f) => `${f.ruleId}:${f.packageName}`),
    ["license-denied:object-form"],
  );
  assert.equal(scan(input).findings.length, 0);
});

test("parseLicensePolicy: malformed policies fail closed with named errors", () => {
  assert.deepEqual(parseLicensePolicy({ deny: ["GPL-3.0-only"], unknown: "deny" }), {
    deny: ["GPL-3.0-only"],
    unknown: "deny",
  });
  assert.throws(() => parseLicensePolicy(null), /policy must be a JSON object/);
  assert.throws(() => parseLicensePolicy({ denyy: ["GPL-3.0-only"] }), /unknown key "denyy"/);
  assert.throws(() => parseLicensePolicy({ allow: ["MIT"], deny: ["MIT"] }), /both "allow" and "deny"/);
  assert.throws(() => parseLicensePolicy({ unknown: "shrug" }), /"unknown" must be/);
  assert.throws(() => parseLicensePolicy({ copyleft: "maybe" }), /"copyleft" must be/);
  assert.throws(() => parseLicensePolicy({ deny: "GPL-3.0-only" }), /"deny" must be an array/);
  assert.throws(() => parseLicensePolicy({ deny: ["not a license!"] }), /must be SPDX license ids/);
  assert.throws(() => parseLicensePolicy({ deny: ["MIT", "MIT"] }), /lists "MIT" twice/);
  assert.throws(() => parseLicensePolicy({ requireProvenance: "yes" }), /"requireProvenance" must be a boolean/);
  // The library entry point validates too: a typo'd gate never scans clean.
  assert.throws(
    () => scanProject({ options: { licensePolicy: { denyy: [] } as never } }),
    /unknown key "denyy"/,
  );
});

function policyProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "nss-policy-"));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockV3({
    "node_modules/gpl-pkg": reg("gpl-pkg"),
    "node_modules/mit-pkg": reg("mit-pkg"),
  })));
  for (const [name, license] of [["gpl-pkg", "GPL-3.0-only"], ["mit-pkg", "MIT"]] as const) {
    const pkgDir = join(dir, "node_modules", name);
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(join(pkgDir, "package.json"), JSON.stringify({
      name, license, repository: `https://github.com/x/${name}`,
    }));
  }
  return dir;
}

test("CLI --policy: deny list trips the gate, malformed policy file exits 2, --require-provenance flags offline scans", async () => {
  const dir = policyProject();
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify({ deny: ["GPL-3.0-only"] }));
  let out = "";
  const code = await runCli([dir, "--policy", policyPath], {
    stdout: (t) => { out += t; }, stderr: () => {}, now: NOW,
  });
  assert.equal(code, 1);
  assert.match(out, /\[HIGH\] license-denied gpl-pkg@1\.0\.0/);
  assert.ok(!out.includes("mit-pkg@"));

  writeFileSync(policyPath, JSON.stringify({ denyy: ["GPL-3.0-only"] }));
  let err = "";
  const badCode = await runCli([dir, "--policy", policyPath], {
    stdout: () => {}, stderr: (t) => { err += t; }, now: NOW,
  });
  assert.equal(badCode, 2);
  assert.match(err, /unknown key "denyy"/);

  let provOut = "";
  const provCode = await runCli([dir, "--require-provenance", "--fail-on", "medium"], {
    stdout: (t) => { provOut += t; }, stderr: () => {}, now: NOW,
  });
  assert.equal(provCode, 1);
  assert.match(provOut, /missing-provenance gpl-pkg/);
  assert.match(provOut, /missing-provenance mit-pkg/);
});

test("CLI --online: registry attestations and license feed the provenance and license gates (injected fetch)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-online-policy-"));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockV3({
    "node_modules/proven-pkg": reg("proven-pkg"),
    "node_modules/unattested-pkg": reg("unattested-pkg"),
  })));
  const fakeFetch = (async (url: string) => {
    const attested = url.includes("proven-pkg");
    return {
      ok: true,
      status: 200,
      json: async () => ({
        maintainers: [{ name: "a" }, { name: "b" }],
        repository: { url: "https://github.com/x/y" },
        time: { created: "2020-01-01T00:00:00Z" },
        "dist-tags": { latest: "1.0.0" },
        versions: {
          "1.0.0": {
            license: attested ? "MIT" : "GPL-3.0-only",
            _npmUser: { name: attested ? "GitHub Actions" : "someone" },
            dist: attested ? { attestations: { url: "https://registry.npmjs.org/-/npm/v1/attestations/proven-pkg@1.0.0" } } : {},
          },
        },
      }),
    };
  }) as unknown as typeof fetch;
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify({ deny: ["GPL-3.0-only"], requireProvenance: true }));
  let out = "";
  const code = await runCli([dir, "--online", "--policy", policyPath], {
    stdout: (t) => { out += t; }, stderr: () => {}, fetchImpl: fakeFetch, now: NOW,
  });
  assert.equal(code, 1);
  assert.match(out, /license-denied unattested-pkg/);
  assert.match(out, /missing-provenance unattested-pkg/);
  assert.ok(!out.includes("proven-pkg@"), out);
});
