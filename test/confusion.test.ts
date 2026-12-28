import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  checkDependencyConfusion,
  parseDependencyConfusionPolicy,
  parseNpmrc,
  runCli,
  scanProject,
  type ScanInput,
} from "../src/index.js";

const SHA = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const PRIVATE = "https://npm.acme.example";

function lockV3(packages: Record<string, Record<string, unknown>>): unknown {
  return { name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, ...packages } };
}

function entry(resolvedHost: string, name = "@acme/widgets", version = "1.2.3"): Record<string, unknown> {
  const bare = name.split("/").pop();
  return { version, resolved: `https://${resolvedHost}/${name}/-/${bare}-${version}.tgz`, integrity: SHA };
}

function rulesOf(input: ScanInput): string[] {
  return scanProject(input).findings.map((f) => `${f.ruleId}:${f.packageName}:${f.severity}`);
}

const POLICY = { privateScopes: ["@acme"], privateRegistries: [PRIVATE] };

test("dependency-confusion: private scope resolving from the public registry is high", () => {
  const rules = rulesOf({
    lockfile: lockV3({ "node_modules/@acme/widgets": entry("registry.npmjs.org") }),
    options: { dependencyConfusion: POLICY },
  });
  assert.deepEqual(rules, ["dependency-confusion:@acme/widgets:high"]);
});

test("dependency-confusion: private scope resolving from the expected private registry is clean", () => {
  const rules = rulesOf({
    lockfile: lockV3({
      "node_modules/@acme/widgets": entry("npm.acme.example"),
      "node_modules/lodash": entry("registry.npmjs.org", "lodash", "4.17.21"),
    }),
    npmrc: `@acme:registry=${PRIVATE}/\n`,
    options: { dependencyConfusion: POLICY },
  });
  assert.deepEqual(rules, []);
});

test("private-registry-mismatch: private package from an unexpected third host, and missing resolved", () => {
  const rules = rulesOf({
    lockfile: lockV3({
      "node_modules/@acme/widgets": entry("npm.someone-else.example"),
      "node_modules/@acme/gadgets": { version: "0.1.0" },
    }),
    options: { dependencyConfusion: POLICY },
  });
  assert.deepEqual(rules.sort(), [
    "private-registry-mismatch:@acme/gadgets:medium",
    "private-registry-mismatch:@acme/widgets:medium",
  ]);
});

test("private-registry-unpinned: no .npmrc scope mapping while default is public", () => {
  const rules = rulesOf({
    lockfile: lockV3({ "node_modules/@acme/widgets": entry("npm.acme.example") }),
    npmrc: "registry=https://registry.npmjs.org/\n",
    options: { dependencyConfusion: POLICY },
  });
  assert.deepEqual(rules, ["private-registry-unpinned:@acme/widgets:medium"]);
});

test("private-registry-unpinned: empty .npmrc still unpinned (npm defaults public); private default registry protects", () => {
  const lockfile = lockV3({ "node_modules/@acme/widgets": entry("npm.acme.example") });
  assert.deepEqual(
    rulesOf({ lockfile, npmrc: "# nothing pinned\n", options: { dependencyConfusion: POLICY } }),
    ["private-registry-unpinned:@acme/widgets:medium"],
  );
  assert.deepEqual(
    rulesOf({ lockfile, npmrc: `registry=${PRIVATE}/\n`, options: { dependencyConfusion: POLICY } }),
    [],
  );
});

test("dependency-confusion: scope explicitly mapped to the public registry flags at config level", () => {
  const findings = scanProject({
    lockfile: lockV3({ "node_modules/@acme/widgets": entry("npm.acme.example") }),
    npmrc: "@acme:registry=https://registry.npmjs.org/\n",
    options: { dependencyConfusion: POLICY },
  }).findings;
  assert.deepEqual(
    findings.map((f) => `${f.ruleId}:${f.packageName}:${f.severity}`),
    ["dependency-confusion:@acme/*:high"],
  );
  assert.match(findings[0]?.evidence ?? "", /@acme:registry/);
});

test("unscoped private name: public resolution is high; public default registry leaves it unpinned", () => {
  const policy = { privatePackages: ["acme-internal-lib"], privateRegistries: [PRIVATE] };
  assert.deepEqual(
    rulesOf({
      lockfile: lockV3({ "node_modules/acme-internal-lib": entry("registry.npmjs.org", "acme-internal-lib") }),
      options: { dependencyConfusion: policy },
    }),
    ["dependency-confusion:acme-internal-lib:high"],
  );
  assert.deepEqual(
    rulesOf({
      lockfile: lockV3({ "node_modules/acme-internal-lib": entry("npm.acme.example", "acme-internal-lib") }),
      npmrc: "registry=https://registry.npmjs.org/\n",
      options: { dependencyConfusion: policy },
    }),
    ["private-registry-unpinned:acme-internal-lib:medium"],
  );
});

test("nested duplicate: a nested public copy flags even when the shallow copy is private", () => {
  const rules = rulesOf({
    lockfile: lockV3({
      "node_modules/@acme/widgets": entry("npm.acme.example"),
      "node_modules/other/node_modules/@acme/widgets": entry("registry.npmjs.org", "@acme/widgets", "9.9.9"),
    }),
    options: { dependencyConfusion: POLICY },
  });
  assert.deepEqual(rules, ["dependency-confusion:@acme/widgets:high"]);
});

test("custom public mirror hosts are treated as public", () => {
  const findings = checkDependencyConfusion(
    [{ name: "@acme/widgets", version: "1.0.0", resolved: "https://registry.yarnpkg.com/@acme/widgets/-/widgets-1.0.0.tgz" }],
    { ...POLICY, publicRegistryHosts: ["registry.npmjs.org", "registry.yarnpkg.com"] },
  );
  assert.deepEqual(findings.map((f) => f.ruleId), ["dependency-confusion"]);
});

test("parseNpmrc: registry lines only; auth tokens never surface; comments and blanks ignored", () => {
  const parsed = parseNpmrc([
    "# comment",
    "; another",
    "",
    "registry=https://registry.npmjs.org/",
    `@acme:registry=${PRIVATE}/`,
    "//npm.acme.example/:_authToken=SECRET-TOKEN-VALUE",
    "always-auth=true",
  ].join("\n"));
  assert.equal(parsed.defaultRegistry, "https://registry.npmjs.org/");
  assert.deepEqual(parsed.scopeRegistries, { "@acme": `${PRIVATE}/` });
  assert.ok(!JSON.stringify(parsed).includes("SECRET-TOKEN-VALUE"));
});

test("parseNpmrc: conflicting duplicates and placeholder registries fail closed without echoing secrets", () => {
  assert.throws(
    () => parseNpmrc("@acme:registry=https://a.example/\n@acme:registry=https://b.example/\n"),
    /conflicting registry values for scope @acme/,
  );
  assert.throws(
    () => parseNpmrc("@acme:registry=https://${NPM_TOKEN}@npm.acme.example/\n"),
    /placeholder/,
  );
  assert.throws(
    () => parseNpmrc("registry=https://user:pass@registry.npmjs.org/\n"),
    /must not embed credentials/,
  );
});

test("policy validation fails closed: empty policy, bad scope, unknown key, public/private overlap", () => {
  assert.throws(() => parseDependencyConfusionPolicy({}), /declares no privateScopes/);
  assert.throws(() => parseDependencyConfusionPolicy({ privateScopes: ["acme"] }), /not a valid npm scope/);
  assert.throws(
    () => parseDependencyConfusionPolicy({ privateScopes: ["@acme"], typoKey: true }),
    /unknown dependency-confusion policy key/,
  );
  assert.throws(
    () => parseDependencyConfusionPolicy({
      privateScopes: ["@acme"],
      privateRegistries: ["https://registry.npmjs.org/"],
    }),
    /contradicts itself/,
  );
  // And through scanProject, not only the parser:
  assert.throws(
    () => scanProject({ lockfile: lockV3({}), options: { dependencyConfusion: {} } }),
    /declares no privateScopes/,
  );
});

test("no policy, no confusion findings: gate is opt-in", () => {
  const rules = rulesOf({
    lockfile: lockV3({ "node_modules/@acme/widgets": entry("registry.npmjs.org") }),
    npmrc: "@acme:registry=https://registry.npmjs.org/\n",
  });
  assert.deepEqual(rules, []);
});

test("CLI: --private-scope reads the project .npmrc, gates high, and never prints the auth token", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-confusion-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockV3({
    "node_modules/@acme/widgets": entry("registry.npmjs.org"),
  })));
  writeFileSync(join(dir, ".npmrc"), [
    "@acme:registry=https://registry.npmjs.org/",
    "//registry.npmjs.org/:_authToken=SECRET-TOKEN-VALUE",
  ].join("\n"));
  let out = "";
  const code = await runCli(
    [dir, "--private-scope", "@acme", "--private-registry", PRIVATE],
    { stdout: (t) => { out += t; }, stderr: () => {} },
  );
  assert.equal(code, 1);
  assert.match(out, /dependency-confusion @acme\/widgets/);
  assert.match(out, /dependency-confusion @acme\/\*/);
  assert.ok(!out.includes("SECRET-TOKEN-VALUE"));
});

test("CLI: clean pinned project exits 0; --private-registry alone and --sbom combination are usage errors", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nss-confusion-clean-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture" }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockV3({
    "node_modules/@acme/widgets": entry("npm.acme.example"),
  })));
  writeFileSync(join(dir, ".npmrc"), `@acme:registry=${PRIVATE}/\n`);
  const io = { stdout: () => {}, stderr: () => {} };
  assert.equal(
    await runCli([dir, "--private-scope=@acme", `--private-registry=${PRIVATE}`], io),
    0,
  );
  assert.equal(await runCli([dir, "--private-registry", PRIVATE], io), 2);
  assert.equal(await runCli([dir, "--sbom", "--private-scope", "@acme"], io), 2);
  assert.equal(await runCli([dir, "--private-scope", "acme"], io), 2);
});
