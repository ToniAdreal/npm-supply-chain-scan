import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  buildSarif,
  checkPrebuiltBinaries,
  classifyTarballFile,
  parseArgs,
  parseTarballInventories,
  runCli,
  scanProject,
} from "../src/index.js";

const NOW = new Date("2027-01-02T00:00:00Z");

function inventory(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    package: "native-widget",
    version: "1.2.3",
    files: [
      { path: "package.json", sizeBytes: 512 },
      { path: "index.js", sizeBytes: 1024 },
      { path: "prebuilds/linux-x64/widget.node", sizeBytes: 204800, magic: "7f454c4602010100" },
      { path: "src/widget.cc", sizeBytes: 4096 },
      { path: "binding.gyp", sizeBytes: 256 },
    ],
    ...overrides,
  };
}

function check(raw: unknown) {
  return checkPrebuiltBinaries(parseTarballInventories(raw), { now: NOW });
}

test("binaries: bundled .node named BUNDLED_BINARY at medium, source present so no escalation", () => {
  const findings = check([inventory()]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.ruleId, "bundled-binary");
  assert.equal(findings[0]?.severity, "medium");
  assert.match(findings[0]?.evidence ?? "", /BUNDLED_BINARY prebuilds\/linux-x64\/widget\.node, 204800 bytes/);
  assert.match(findings[0]?.evidence ?? "", /magic bytes 7f454c4602010100 confirm ELF/);
});

test("binaries: binary without native source escalates to binary-without-source high", () => {
  const findings = check([inventory({
    files: [
      { path: "index.js" },
      { path: "build/Release/widget.node" },
      { path: "vendor/libwidget.so.1.2" },
    ],
  })]);
  const bundled = findings.filter((f) => f.ruleId === "bundled-binary");
  assert.equal(bundled.length, 2);
  const escalated = findings.find((f) => f.ruleId === "binary-without-source");
  assert.equal(escalated?.severity, "high");
  assert.match(escalated?.evidence ?? "", /build\/Release\/widget\.node, vendor\/libwidget\.so\.1\.2/);
});

test("binaries: magic bytes behind a .js name are a disguised binary at high", () => {
  const findings = check([inventory({
    files: [{ path: "lib/helper.js", magic: "4d5a9000" }, { path: "src/helper.cc" }],
  })]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "high");
  assert.match(findings[0]?.evidence ?? "", /PE\/COFF \(MZ\) behind a non-binary name/);
  assert.match(findings[0]?.message ?? "", /disguised/);
});

test("binaries: classify covers wasm, versioned .so, and refuses .bin shims", () => {
  assert.match(classifyTarballFile({ path: "dist/core.wasm" })?.reason ?? "", /WebAssembly/);
  assert.match(classifyTarballFile({ path: "lib/libx.so.3" })?.reason ?? "", /versioned/);
  assert.equal(classifyTarballFile({ path: "bin/cli.bin" }), null);
  assert.equal(classifyTarballFile({ path: "index.js", magic: "23212f75" }), null);
});

test("binaries: install-script download URL named BINARY_DOWNLOAD, checksum decides severity", () => {
  const bare = check([inventory({
    files: [{ path: "index.js" }],
    scripts: { postinstall: "node-pre-gyp install --fallback-to-build=false # https://releases.example.com/widget-v1.2.3.tar.gz" },
  })]);
  assert.equal(bare.length, 1);
  assert.equal(bare[0]?.ruleId, "binary-download");
  assert.equal(bare[0]?.severity, "high");
  assert.match(bare[0]?.evidence ?? "", /BINARY_DOWNLOAD in postinstall script: https:\/\/releases\.example\.com\/widget-v1\.2\.3\.tar\.gz via node-pre-gyp/);
  assert.match(bare[0]?.evidence ?? "", /no checksum verification named/);

  const checked = check([inventory({
    files: [{ path: "index.js" }],
    scripts: { install: "curl -fsSL https://example.com/w.tgz -o w.tgz && echo abc123  w.tgz | sha256sum -c -" },
  })]);
  assert.equal(checked[0]?.severity, "medium");
  assert.match(checked[0]?.evidence ?? "", /HTTPS with a checksum named/);

  const plainHttp = check([inventory({
    files: [{ path: "index.js" }],
    scripts: { preinstall: "wget http://example.com/w.tgz && sha512sum -c sums" },
  })]);
  assert.equal(plainHttp[0]?.severity, "high");
  assert.match(plainHttp[0]?.evidence ?? "", /plain HTTP/);
});

test("binaries: non-install scripts and URL-free install scripts do not flag downloads", () => {
  const findings = check([inventory({
    files: [{ path: "index.js" }],
    scripts: { test: "curl https://example.com/fixture.json", postinstall: "node-gyp rebuild" },
  })]);
  assert.equal(findings.length, 0);
});

test("binaries: verified attestation downgrades one step and is quoted; claimed does not", () => {
  const verified = check([inventory({
    files: [{ path: "index.js" }, { path: "widget.node" }],
    attestation: { verified: true, predicateType: "https://slsa.dev/provenance/v1" },
  })]);
  assert.equal(verified.find((f) => f.ruleId === "bundled-binary")?.severity, "low");
  assert.equal(verified.find((f) => f.ruleId === "binary-without-source")?.severity, "medium");
  assert.match(verified[0]?.evidence ?? "", /downgraded one step: caller-declared verified attestation \(https:\/\/slsa\.dev\/provenance\/v1\)/);

  const claimed = check([inventory({
    files: [{ path: "index.js" }, { path: "widget.node" }],
    attestation: { verified: false },
  })]);
  assert.equal(claimed.find((f) => f.ruleId === "bundled-binary")?.severity, "medium");
  assert.match(claimed[0]?.evidence ?? "", /attestation claimed but not verified, so no downgrade/);
});

test("binaries: attestation does not downgrade an install-time download", () => {
  const findings = check([inventory({
    files: [{ path: "index.js" }],
    scripts: { postinstall: "curl https://example.com/w.tgz" },
    attestation: { verified: true },
  })]);
  assert.equal(findings[0]?.severity, "high");
  assert.match(findings[0]?.evidence ?? "", /covers the tarball, not this download, so no downgrade/);
});

test("binaries: valid exemption suppresses and is named at info; expired returns the finding", () => {
  const raw = {
    inventories: [inventory({ files: [{ path: "index.js" }, { path: "widget.node" }] })],
    exemptions: [{
      package: "native-widget",
      path: "widget.node",
      justification: "vendor addon reviewed in ticket SEC-1",
      author: "platform@example.com",
      expiresAt: "2027-06-01T00:00:00Z",
    }],
  };
  const waived = check(raw);
  assert.equal(waived.length, 1);
  assert.equal(waived[0]?.ruleId, "binary-exempted");
  assert.equal(waived[0]?.severity, "info");
  assert.match(waived[0]?.evidence ?? "", /vendor addon reviewed in ticket SEC-1 \(waived by platform@example\.com, expires 2027-06-01/);

  const expired = checkPrebuiltBinaries(parseTarballInventories(raw), {
    now: new Date("2027-06-01T00:00:00Z"),
  });
  assert.equal(expired.some((f) => f.ruleId === "binary-exempted"), false);
  const back = expired.find((f) => f.ruleId === "bundled-binary");
  assert.match(back?.evidence ?? "", /EXEMPTION_EXPIRED/);
  assert.equal(expired.some((f) => f.ruleId === "binary-without-source"), true);
});

test("binaries: malformed inventories fail closed", () => {
  assert.throws(() => parseTarballInventories([{ package: "x" }]), /files must be an array/);
  assert.throws(
    () => parseTarballInventories([{ package: "x", files: [{ path: "../escape.node" }] }]),
    /must not contain/,
  );
  assert.throws(
    () => parseTarballInventories([{ package: "x", files: [{ path: "a.node", magic: "xyz" }] }]),
    /even-length hex/,
  );
  assert.throws(
    () => parseTarballInventories([{ package: "x", files: [{ path: "a.node", sizeBytes: -1 }] }]),
    /non-negative integer/,
  );
  assert.throws(
    () => parseTarballInventories([
      { package: "x", files: [{ path: "a.node", sizeBytes: 1 }, { path: "a.node", sizeBytes: 2 }] },
    ]),
    /conflicting size\/magic/,
  );
  assert.throws(
    () => parseTarballInventories([{ package: "x", files: [], attestation: {} }]),
    /verified must be a boolean/,
  );
  assert.throws(
    () => parseTarballInventories({
      inventories: [{ package: "x", files: [{ path: "index.js" }] }],
      exemptions: [{ package: "x", path: "index.js", justification: "j", author: "a", expiresAt: "2027-06-01T00:00:00Z" }],
    }),
    /does not classify as a binary/,
  );
  assert.throws(
    () => parseTarballInventories({
      inventories: [{ package: "x", files: [{ path: "a.node" }] }],
      exemptions: [{ package: "ghost", path: "a.node", justification: "j", author: "a", expiresAt: "2027-06-01T00:00:00Z" }],
    }),
    /no tarball inventory/,
  );
});

test("binaries: map shape parses and key/name mismatch fails closed", () => {
  const parsed = parseTarballInventories({
    "native-widget": { version: "1.2.3", files: [{ path: "widget.node" }] },
  });
  assert.equal(parsed.inventories[0]?.packageName, "native-widget");
  assert.throws(
    () => parseTarballInventories({ other: { package: "native-widget", files: [] } }),
    /keyed under "other"/,
  );
});

const LOCKFILE = {
  lockfileVersion: 3,
  packages: {
    "": { name: "demo", version: "0.0.0", dependencies: { "native-widget": "^1.2.3" } },
    "node_modules/native-widget": {
      version: "1.2.3",
      resolved: "https://registry.npmjs.org/native-widget/-/native-widget-1.2.3.tgz",
      integrity: "sha512-abc",
    },
  },
};

test("binaries: scanProject integration gates, paths attach, stale inventory fails closed", () => {
  const report = scanProject({
    packageJson: { name: "demo", dependencies: { "native-widget": "^1.2.3" } },
    lockfile: LOCKFILE,
    tarballInventories: [inventory({ files: [{ path: "index.js" }, { path: "widget.node" }] })],
    options: { now: NOW },
  });
  const rules = report.findings.map((f) => f.ruleId);
  assert.deepEqual(rules.sort(), ["binary-without-source", "bundled-binary"]);
  assert.equal(report.counts.high, 1);
  assert.match(JSON.stringify(report.findings[0]?.dependencyPath?.path ?? []), /native-widget/);

  assert.throws(
    () => scanProject({ lockfile: LOCKFILE, tarballInventories: [inventory({ package: "ghost" })] }),
    /not in the lockfile/,
  );
  assert.throws(
    () => scanProject({ lockfile: LOCKFILE, tarballInventories: [inventory({ version: "9.9.9" })] }),
    /stale inventory/,
  );
});

test("binaries: SARIF catalogues the new rules", () => {
  const report = scanProject({
    lockfile: LOCKFILE,
    tarballInventories: [inventory({ files: [{ path: "index.js" }, { path: "widget.node" }] })],
    options: { now: NOW },
  });
  const sarif = buildSarif(report, { lockfileUri: "package-lock.json" });
  const ruleIds = sarif.runs[0]?.tool.driver.rules.map((r) => r.id).sort();
  assert.deepEqual(ruleIds, ["binary-without-source", "bundled-binary"]);
});

test("binaries: CLI --tarball-inventories gates and rejects --sbom combination", async () => {
  const dir = mkdtempSync(join(tmpdir(), "binaries-cli-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "demo", dependencies: { "native-widget": "^1.2.3" } }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(LOCKFILE));
  const invPath = join(dir, "inventories.json");
  writeFileSync(invPath, JSON.stringify([inventory({ files: [{ path: "index.js" }, { path: "widget.node" }] })]));
  let out = "";
  const code = await runCli([dir, "--tarball-inventories", invPath], {
    stdout: (t) => { out += t; },
    stderr: () => {},
    now: NOW,
  });
  assert.equal(code, 1);
  assert.match(out, /\[HIGH\] binary-without-source native-widget@1\.2\.3/);
  assert.equal(parseArgs([dir, "--tarball-inventories=inv.json"]).tarballInventoriesPath, "inv.json");
  assert.throws(() => parseArgs([dir, "--sbom", "--tarball-inventories", "inv.json"]), /cannot be combined/);
});
