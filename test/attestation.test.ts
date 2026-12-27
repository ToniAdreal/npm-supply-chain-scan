import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  dssePae,
  integrityDigest,
  parseArgs,
  parseAttestationsFile,
  runCli,
  scanProject,
  verifyAttestation,
} from "../src/index.js";

const PKG = "provenance-demo-pkg";
const VERSION = "1.0.0";
const TARBALL = Buffer.from("fake tarball bytes for provenance-demo-pkg@1.0.0");
const INTEGRITY = `sha512-${createHash("sha512").update(TARBALL).digest("base64")}`;
const DIGEST_HEX = createHash("sha512").update(TARBALL).digest("hex");

function statement(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: `pkg:npm/${PKG}@${VERSION}`, digest: { sha512: DIGEST_HEX } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: { buildDefinition: { buildType: "https://example.invalid/build/v1" } },
    ...extra,
  };
}

function envelope(
  privateKey: KeyObject,
  stmt: Record<string, unknown> = statement(),
  payloadType = "application/vnd.in-toto+json",
): Record<string, unknown> {
  const payload = Buffer.from(JSON.stringify(stmt), "utf8");
  const pae = dssePae(payloadType, payload);
  const sig = privateKey.asymmetricKeyType === "ec"
    ? cryptoSign("sha256", pae, { key: privateKey, dsaEncoding: "der" })
    : cryptoSign(null, pae, privateKey);
  return {
    payloadType,
    payload: payload.toString("base64"),
    signatures: [{ keyid: "test-key", sig: sig.toString("base64") }],
  };
}

function ed25519(): { publicPem: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey,
  };
}

function lockfile(): unknown {
  return {
    lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "0.0.0" },
      [`node_modules/${PKG}`]: {
        version: VERSION,
        resolved: `https://registry.npmjs.org/${PKG}/-/${PKG}-${VERSION}.tgz`,
        integrity: INTEGRITY,
      },
    },
  };
}

const CLEAN_META = {
  [PKG]: {
    repository: "https://github.com/example/provenance-demo-pkg",
    maintainers: ["alice", "bob"],
    publishedAt: "2020-01-01T00:00:00Z",
    provenance: null,
  },
};

test("dssePae matches the DSSE specification example byte for byte", () => {
  const pae = dssePae("http://example.com/HelloWorld", Buffer.from("hello world", "utf8"));
  assert.equal(pae.toString("utf8"), "DSSEv1 29 http://example.com/HelloWorld 11 hello world");
});

test("a valid Ed25519 attestation verifies and satisfies requireProvenance", () => {
  const { publicPem, privateKey } = ed25519();
  const env = envelope(privateKey);
  const verdict = verifyAttestation(env, {
    publicKeysPem: [publicPem],
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  });
  assert.equal(verdict.ok, true, verdict.reasons.join("; "));
  assert.equal(verdict.trust, "pinned-key");
  assert.equal(verdict.predicateType, "https://slsa.dev/provenance/v1");

  const report = scanProject({
    lockfile: lockfile(),
    metadata: CLEAN_META,
    attestations: { [PKG]: { envelope: env, publicKeyPem: publicPem } },
    options: { requireProvenance: true, now: new Date("2026-12-27T00:00:00Z") },
  });
  assert.deepEqual(report.findings, []);
});

test("tampering with the payload after signing fails as signature-invalid", () => {
  const { publicPem, privateKey } = ed25519();
  const env = envelope(privateKey);
  const forged = statement({
    subject: [{ name: `pkg:npm/${PKG}@${VERSION}`, digest: { sha512: "00".repeat(64) } }],
  });
  env["payload"] = Buffer.from(JSON.stringify(forged), "utf8").toString("base64");
  const verdict = verifyAttestation(env, {
    publicKeysPem: [publicPem],
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  });
  assert.equal(verdict.ok, false);
  assert.ok(verdict.failures.includes("attestation-signature-invalid"));

  // Scan level: the named high finding supersedes missing-provenance.
  const report = scanProject({
    lockfile: lockfile(),
    metadata: CLEAN_META,
    attestations: { [PKG]: { envelope: env, publicKeyPem: publicPem } },
    options: { requireProvenance: true, now: new Date("2026-12-27T00:00:00Z") },
  });
  assert.ok(report.findings.some((f) => f.ruleId === "attestation-signature-invalid" && f.severity === "high"));
  assert.ok(!report.findings.some((f) => f.ruleId === "missing-provenance"));
});

test("a correctly signed statement for a different tarball is a subject mismatch", () => {
  const { publicPem, privateKey } = ed25519();
  const otherDigest = createHash("sha512").update("some other tarball").digest("hex");
  const env = envelope(privateKey, statement({
    subject: [{ name: `pkg:npm/${PKG}@${VERSION}`, digest: { sha512: otherDigest } }],
  }));
  const verdict = verifyAttestation(env, {
    publicKeysPem: [publicPem],
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  });
  assert.deepEqual(verdict.failures, ["attestation-subject-mismatch"]);
  assert.match(verdict.reasons[0] ?? "", /!= lockfile integrity digest/);
});

test("unknown predicateType is rejected unless the caller allowlists it", () => {
  const { publicPem, privateKey } = ed25519();
  const env = envelope(privateKey, statement({ predicateType: "https://example.invalid/claim/v9" }));
  const base = {
    publicKeysPem: [publicPem],
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  };
  assert.deepEqual(verifyAttestation(env, base).failures, ["attestation-predicate-unsupported"]);
  const allowed = verifyAttestation(env, {
    ...base,
    allowedPredicateTypes: ["https://example.invalid/claim/v9"],
  });
  assert.equal(allowed.ok, true, allowed.reasons.join("; "));
});

test("ECDSA P-256 signatures verify; a wrong pinned key does not", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const env = envelope(privateKey);
  const base = {
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  };
  assert.equal(verifyAttestation(env, { ...base, publicKeysPem: [publicPem] }).ok, true);
  const stranger = ed25519();
  const verdict = verifyAttestation(env, { ...base, publicKeysPem: [stranger.publicPem] });
  assert.deepEqual(verdict.failures, ["attestation-signature-invalid"]);
});

test("malformed envelopes fail closed with named reasons, never throw", () => {
  const { publicPem } = ed25519();
  for (const bad of [
    null,
    "not an envelope",
    { payloadType: "application/vnd.in-toto+json", payload: "!!!not-base64!!!", signatures: [{ sig: "AAAA" }] },
    { payloadType: "application/vnd.in-toto+json", payload: "e30=", signatures: [] },
    { payload: "e30=", signatures: [{ sig: "AAAA" }] },
  ]) {
    const verdict = verifyAttestation(bad, { publicKeysPem: [publicPem] });
    assert.equal(verdict.ok, false);
    assert.ok(verdict.failures.includes("attestation-malformed"), JSON.stringify(bad));
  }
  // No trust anchor at all: signature cannot be established.
  const { privateKey } = ed25519();
  const verdict = verifyAttestation(envelope(privateKey), {});
  assert.deepEqual(verdict.failures, ["attestation-signature-invalid"]);
  assert.match(verdict.reasons[0] ?? "", /no pinned public key/);
});

// Test-only self-signed leaf (generated for this suite; not a real identity).
const TEST_CERT_DER_B64 =
  "MIIB7DCCAZOgAwIBAgIUCAK+xTa763pvk1vJYwAIb+Sp7oAwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLdGVzdC1zaWduZXIwHhcNMjYxMjI3MTIyOTQ0WhcNMzYxMjI0MTIyOTQ0WjAWMRQwEgYDVQQDDAt0ZXN0LXNpZ25lcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHinwBZYiOb7PMo6+3/KPkKtJV2sebXYis6TbZF/vy0LPRBAxl9xUb2QWLyaN9atlnXw0ttYX/t50ZG5lx7uobOjgb4wgbswHQYDVR0OBBYEFHTASAPRp1b4sx+1gGjGj9bnq8WHMB8GA1UdIwQYMBaAFHTASAPRp1b4sx+1gGjGj9bnq8WHMA8GA1UdEwEB/wQFMAMBAf8waAYDVR0RBGEwX4ZdaHR0cHM6Ly9naXRodWIuY29tL2V4YW1wbGUvcHJvdmVuYW5jZS1kZW1vLXBrZy8uZ2l0aHViL3dvcmtmbG93cy9yZWxlYXNlLnltbEByZWZzL3RhZ3MvdjEuMC4wMAoGCCqGSM49BAMCA0cAMEQCIAgwoABCyHL7lfLwqgTFv0kTq3N00/uq3tS9mmZpFXYVAiAGAX6QEa21SjAFBFq4UV82+tjEUkUwn8m0bpWntNDLWg==";
const TEST_CERT_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfbl23xuetosr1m7h
Avk7FNyxieopAkPZ2DzbUdJduLShRANCAAR4p8AWWIjm+zzKOvt/yj5CrSVdrHm1
2IrOk22Rf78tCz0QQMZfcVG9kFi8mjfWrZZ18NLbWF/7edGRuZce7qGz
-----END PRIVATE KEY-----
`;
const TEST_IDENTITY =
  "https://github.com/example/provenance-demo-pkg/.github/workflows/release.yml@refs/tags/v1.0.0";

test("Sigstore bundle: leaf cert is not trusted by default, identity checked on opt-in", async () => {
  const { createPrivateKey } = await import("node:crypto");
  const bundle = {
    mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: {
      certificate: { rawBytes: TEST_CERT_DER_B64 },
      tlogEntries: [{ logIndex: "1" }],
    },
    dsseEnvelope: envelope(createPrivateKey(TEST_CERT_KEY_PEM)),
  };
  const base = {
    expectedPackage: { name: PKG, version: VERSION },
    expectedIntegrity: INTEGRITY,
  };
  const untrusted = verifyAttestation(bundle, base);
  assert.equal(untrusted.ok, false);
  assert.ok(untrusted.failures.includes("attestation-signature-invalid"));
  assert.ok(untrusted.unsupported.includes("rekor-transparency-log-not-verified"));
  assert.ok(untrusted.unsupported.includes("certificate-chain-not-verified"));

  const optedIn = verifyAttestation(bundle, {
    ...base,
    allowBundleCertificate: true,
    expectedIdentity: TEST_IDENTITY,
  });
  assert.equal(optedIn.ok, true, optedIn.reasons.join("; "));
  assert.equal(optedIn.trust, "bundle-certificate-unverified-chain");

  const wrongIdentity = verifyAttestation(bundle, {
    ...base,
    allowBundleCertificate: true,
    expectedIdentity: "https://github.com/attacker/other/.github/workflows/release.yml@refs/tags/v1.0.0",
  });
  assert.deepEqual(wrongIdentity.failures, ["attestation-identity-mismatch"]);
});

test("attestations for packages outside the lockfile fail closed", () => {
  const { publicPem, privateKey } = ed25519();
  assert.throws(
    () => scanProject({
      lockfile: lockfile(),
      attestations: { "not-installed-pkg": { envelope: envelope(privateKey), publicKeyPem: publicPem } },
    }),
    /not in the lockfile/,
  );
});

test("integrityDigest converts lockfile integrity to subject hex", () => {
  assert.deepEqual(integrityDigest(INTEGRITY), { alg: "sha512", hex: DIGEST_HEX });
  assert.equal(integrityDigest("sha512-!!!"), undefined);
  assert.equal(integrityDigest("md5-AAAA"), undefined);
});

test("CLI --attestations verifies from file and malformed files exit 2", async () => {
  const { publicPem, privateKey } = ed25519();
  const dir = mkdtempSync(join(tmpdir(), "nss-att-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "demo", version: "0.0.0" }));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lockfile()));
  const goodPath = join(dir, "attestations.json");
  writeFileSync(goodPath, JSON.stringify({
    [PKG]: { envelope: envelope(privateKey), publicKeyPem: publicPem },
  }));
  assert.equal(parseArgs([dir, "--attestations", goodPath]).attestationsPath, goodPath);

  let out = "";
  const code = await runCli([dir, "--require-provenance", "--attestations", goodPath], {
    stdout: (t) => { out += t; },
    stderr: (t) => { out += t; },
    now: new Date("2026-12-27T00:00:00Z"),
  });
  assert.equal(code, 0, out);
  assert.match(out, /no supply-chain risk signals/);

  const badPath = join(dir, "bad.json");
  writeFileSync(badPath, JSON.stringify({ [PKG]: { envelope: {}, surprise: true } }));
  assert.throws(() => parseAttestationsFile(JSON.parse(JSON.stringify({ [PKG]: { surprise: 1 } }))), /unknown key/);
  let err = "";
  const badCode = await runCli([dir, "--attestations", badPath], {
    stdout: () => {},
    stderr: (t) => { err += t; },
  });
  assert.equal(badCode, 2);
  assert.match(err, /unknown key "surprise"/);
});
