import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSbom,
  integrityToHash,
  licenseChoices,
  npmPurl,
  parseArgs,
  renderSbom,
  runCli,
  splitScopedName,
} from "../src/index.js";

const NOW = new Date("2026-12-24T15:30:00Z");
// sha512 of 64 zero bytes, base64 — a well-formed integrity string.
const SHA512_ZEROS = `sha512-${Buffer.alloc(64).toString("base64")}`;

function lockV3(packages: Record<string, Record<string, unknown>>): unknown {
  return {
    name: "fixture",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: { "": { name: "fixture", version: "1.0.0" }, ...packages },
  };
}

test("npmPurl/splitScopedName: scoped names encode the @ and split group from name", () => {
  assert.equal(npmPurl("lodash", "4.17.21"), "pkg:npm/lodash@4.17.21");
  assert.equal(npmPurl("@types/node", "26.6.6"), "pkg:npm/%40types/node@26.6.6");
  assert.equal(npmPurl("lodash"), "pkg:npm/lodash");
  assert.deepEqual(splitScopedName("@types/node"), { group: "@types", name: "node" });
  assert.deepEqual(splitScopedName("lodash"), { name: "lodash" });
});

test("integrityToHash: sha512 base64 transcribes to hex; malformed hashes are omitted, not approximated", () => {
  assert.deepEqual(integrityToHash(SHA512_ZEROS), {
    alg: "SHA-512",
    content: "00".repeat(64),
  });
  assert.equal(integrityToHash("sha512-not!!base64"), undefined);
  assert.equal(integrityToHash("md5-AAAA"), undefined);
  assert.equal(integrityToHash("sha512-AAAA"), undefined); // wrong length
  assert.equal(integrityToHash("no-dash-here"), undefined);
});

test("licenseChoices: known id, compound expression, and verbatim name for the unrecognized", () => {
  assert.deepEqual(licenseChoices("MIT"), [{ license: { id: "MIT" } }]);
  assert.deepEqual(licenseChoices("(MIT OR GPL-3.0-only)"), [
    { expression: "(MIT OR GPL-3.0-only)" },
  ]);
  assert.deepEqual(licenseChoices("SEE LICENSE IN LICENSE.txt"), [
    { license: { name: "SEE LICENSE IN LICENSE.txt" } },
  ]);
});

test("buildSbom: components carry purl, licenses, hashes, distribution URL, and dev scope", () => {
  const bom = buildSbom({
    packageJson: { name: "fixture", version: "1.0.0", dependencies: { lodash: "^4.17.21" } },
    lockfile: lockV3({
      "node_modules/lodash": {
        version: "4.17.21",
        resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        integrity: SHA512_ZEROS,
        license: "MIT",
      },
      "node_modules/@types/node": { version: "26.6.6", dev: true },
    }),
    installedPackages: { lodash: { name: "lodash", license: "MIT" } },
    metadata: { "@types/node": { license: "MIT" } },
    now: NOW,
  });
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.5");
  assert.equal(bom.metadata.timestamp, "2026-12-24T15:30:00.000Z");
  assert.equal(bom.metadata.component?.name, "fixture");
  assert.deepEqual(
    bom.components.map((c) => c.purl),
    ["pkg:npm/%40types/node@26.6.6", "pkg:npm/lodash@4.17.21"],
  );
  const lodash = bom.components.find((c) => c.name === "lodash");
  assert.deepEqual(lodash?.licenses, [{ license: { id: "MIT" } }]);
  assert.deepEqual(lodash?.hashes, [{ alg: "SHA-512", content: "00".repeat(64) }]);
  assert.equal(lodash?.scope, "required");
  assert.equal(
    lodash?.externalReferences?.[0]?.url,
    "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
  );
  const types = bom.components.find((c) => c.name === "node");
  assert.equal(types?.group, "@types");
  assert.equal(types?.scope, "optional"); // dev dependency
  // No integrity in the lock entry: hashes omitted and named, not invented.
  assert.equal(types?.hashes, undefined);
  assert.deepEqual(types?.properties, [
    { name: "npm-supply-chain-scan:omitted-fields", value: "hashes" },
  ]);
  // Root depends on its direct dependency only.
  const rootDeps = bom.dependencies.find((d) => d.ref === "pkg:npm/fixture@1.0.0");
  assert.deepEqual(rootDeps?.dependsOn, ["pkg:npm/lodash@4.17.21"]);
});

test("buildSbom: nested duplicate versions stay distinct and edges resolve to the nearest copy", () => {
  const bom = buildSbom({
    lockfile: lockV3({
      "node_modules/a": { version: "1.0.0", dependencies: { shared: "^2.0.0" } },
      "node_modules/a/node_modules/shared": { version: "2.0.0" },
      "node_modules/b": { version: "1.0.0", dependencies: { shared: "^1.0.0" } },
      "node_modules/shared": { version: "1.5.0" },
    }),
    now: NOW,
  });
  assert.deepEqual(
    bom.components.map((c) => c.purl),
    [
      "pkg:npm/a@1.0.0",
      "pkg:npm/b@1.0.0",
      "pkg:npm/shared@1.5.0",
      "pkg:npm/shared@2.0.0",
    ],
  );
  const depsOf = (ref: string) => bom.dependencies.find((d) => d.ref === ref)?.dependsOn;
  assert.deepEqual(depsOf("pkg:npm/a@1.0.0"), ["pkg:npm/shared@2.0.0"]);
  assert.deepEqual(depsOf("pkg:npm/b@1.0.0"), ["pkg:npm/shared@1.5.0"]);
  assert.deepEqual(depsOf("pkg:npm/shared@1.5.0"), []);
  // No license/hash sources anywhere: both fields omitted and named.
  for (const c of bom.components) {
    assert.equal(c.licenses, undefined);
    assert.deepEqual(c.properties, [
      { name: "npm-supply-chain-scan:omitted-fields", value: "hashes,licenses" },
    ]);
  }
});

test("buildSbom: v1 lockfile tree, deterministic output, malformed lockfile fails closed", () => {
  const input = {
    lockfile: {
      lockfileVersion: 1,
      dependencies: {
        zeta: { version: "1.0.0", dependencies: { alpha: { version: "2.0.0" } } },
        alpha: { version: "2.0.0" },
      },
    },
    now: NOW,
  };
  const bom = buildSbom(input);
  // Same name@version at two tree positions collapses to one component.
  assert.deepEqual(
    bom.components.map((c) => c.purl),
    ["pkg:npm/alpha@2.0.0", "pkg:npm/zeta@1.0.0"],
  );
  assert.deepEqual(
    bom.dependencies.find((d) => d.ref === "pkg:npm/zeta@1.0.0")?.dependsOn,
    ["pkg:npm/alpha@2.0.0"],
  );
  assert.equal(renderSbom(input), renderSbom(input)); // deterministic
  assert.throws(() => buildSbom({ lockfile: { nope: true } }), /neither/);
});

test("CLI --sbom: exports CycloneDX JSON and exits 0 even when findings would trip the gate", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-sbom-"));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { lodahs: "^1.0.0" } }),
  );
  writeFileSync(
    join(dir, "package-lock.json"),
    JSON.stringify(
      lockV3({
        "node_modules/lodahs": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz",
          integrity: SHA512_ZEROS,
          hasInstallScript: true,
        },
      }),
    ),
  );
  assert.equal(parseArgs([dir, "--sbom"]).sbom, true);
  let out = "";
  const code = await runCli([dir, "--sbom"], {
    stdout: (t) => { out += t; },
    stderr: () => {},
    now: NOW,
  });
  assert.equal(code, 0);
  const bom = JSON.parse(out) as { bomFormat: string; components: { purl: string }[] };
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.deepEqual(bom.components.map((c) => c.purl), ["pkg:npm/lodahs@1.0.0"]);
});
