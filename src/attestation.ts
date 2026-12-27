/**
 * Offline DSSE / in-toto attestation verification (Sigstore bundle subset).
 *
 * The caller supplies the attestation — a raw DSSE envelope or a Sigstore
 * bundle wrapping one — plus the trust anchor to check it against. Nothing
 * is fetched: no registry, no Fulcio, no Rekor. What is verified here:
 *
 *   - the DSSE pre-authentication encoding (PAE) is recomputed byte-exactly
 *     and at least one signature verifies against a caller-pinned public
 *     key (Ed25519, ECDSA, or RSA via node:crypto);
 *   - the payload is an in-toto Statement whose predicateType is on an
 *     allowlist (SLSA provenance and the npm publish attestation by
 *     default);
 *   - a subject names the expected package and its digest matches the
 *     lockfile integrity hash, byte for byte after base64→hex conversion.
 *
 * What is deliberately NOT verified, and named in `unsupported` on every
 * verdict it applies to: the Rekor transparency log, the Fulcio
 * certificate chain, and signing time. A leaf certificate inside a bundle
 * is therefore not a trust anchor on its own — anyone can mint one — so
 * bundle-certificate verification only happens when the caller explicitly
 * opts in with `allowBundleCertificate`, accepting that residual risk.
 * Every mismatch fails closed with a named code; nothing is waved through.
 */
import { createPublicKey, verify as cryptoVerify, X509Certificate, type KeyObject } from "node:crypto";

export type AttestationFailureCode =
  | "attestation-malformed"
  | "attestation-signature-invalid"
  | "attestation-subject-mismatch"
  | "attestation-predicate-unsupported"
  | "attestation-identity-mismatch";

export interface AttestationSubject {
  name: string;
  digest: Record<string, string>;
}

export interface AttestationVerdict {
  ok: boolean;
  /** Named failure codes; empty exactly when `ok` is true. */
  failures: AttestationFailureCode[];
  /** Human-readable detail per failure, same order as `failures`. */
  reasons: string[];
  predicateType?: string;
  subjects: AttestationSubject[];
  /** How the verifying key was trusted, when a signature verified. */
  trust?: "pinned-key" | "bundle-certificate-unverified-chain";
  /** Checks this offline subset does not perform, named rather than implied. */
  unsupported: string[];
}

export interface VerifyAttestationOptions {
  /** Caller-pinned public keys, PEM (SPKI). The real trust anchor. */
  publicKeysPem?: readonly string[];
  /** Expected package; a subject must name it (purl or plain forms). */
  expectedPackage?: { name: string; version?: string };
  /** Exact expected subject name; overrides the package-name forms. */
  expectedSubjectName?: string;
  /** Lockfile integrity string ("sha512-<base64>") the subject digest must match. */
  expectedIntegrity?: string;
  /** Predicate allowlist; defaults to SLSA provenance + npm publish. */
  allowedPredicateTypes?: readonly string[];
  /**
   * Exact identity (SAN URI/email) the bundle leaf certificate must carry.
   * Only meaningful together with `allowBundleCertificate`.
   */
  expectedIdentity?: string;
  /**
   * Accept the bundle's leaf certificate as the verifying key without
   * chain verification. Off by default: an unverified chain proves only
   * internal consistency, not who signed.
   */
  allowBundleCertificate?: boolean;
}

/** One package's attestation input, as supplied to the scan / CLI file. */
export interface AttestationInput {
  /** Sigstore bundle JSON (with `dsseEnvelope`), or a raw DSSE envelope. */
  bundle?: unknown;
  /** Raw DSSE envelope JSON. */
  envelope?: unknown;
  publicKeyPem?: string;
  publicKeysPem?: readonly string[];
  expectedIdentity?: string;
  allowBundleCertificate?: boolean;
  allowedPredicateTypes?: readonly string[];
}

export const DEFAULT_ALLOWED_PREDICATE_TYPES: readonly string[] = [
  "https://slsa.dev/provenance/v1",
  "https://slsa.dev/provenance/v0.2",
  "https://github.com/npm/attestation/tree/main/specs/publish/v0.1",
];

const IN_TOTO_STATEMENT_TYPES: ReadonlySet<string> = new Set([
  "https://in-toto.io/Statement/v1",
  "https://in-toto.io/Statement/v0.1",
]);
const DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json";
const MAX_PAYLOAD_BYTES = 1_048_576;
const MAX_SIGNATURES = 16;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

/**
 * DSSE pre-authentication encoding:
 * `DSSEv1 SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload`,
 * lengths as decimal ASCII over the raw bytes.
 */
export function dssePae(payloadType: string, payload: Buffer): Buffer {
  const typeBytes = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, "ascii"),
    typeBytes,
    Buffer.from(` ${payload.length} `, "ascii"),
    payload,
  ]);
}

/** Strict canonical base64: alphabet, padding, and re-encoding must match. */
function decodeBase64Strict(value: unknown): Buffer | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0) return undefined;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return undefined;
  const bytes = Buffer.from(value, "base64");
  return bytes.toString("base64") === value ? bytes : undefined;
}

interface Envelope {
  payloadType: string;
  payload: Buffer;
  signatures: { keyid?: string; sig: Buffer }[];
  certificateDer?: Buffer;
  hasTlogEntries: boolean;
}

function parseEnvelope(input: unknown): Envelope | string {
  let envelope: unknown = input;
  let certificateDer: Buffer | undefined;
  let hasTlogEntries = false;
  if (isRecord(input) && isRecord(input["dsseEnvelope"])) {
    // Sigstore bundle: verificationMaterial carries the leaf certificate
    // and any Rekor entries (named unsupported, never silently trusted).
    envelope = input["dsseEnvelope"];
    const material = input["verificationMaterial"];
    if (isRecord(material)) {
      const cert = material["certificate"];
      if (isRecord(cert)) certificateDer = decodeBase64Strict(cert["rawBytes"]);
      hasTlogEntries = Array.isArray(material["tlogEntries"]) && material["tlogEntries"].length > 0;
    }
  }
  if (!isRecord(envelope)) return "attestation is not a DSSE envelope or Sigstore bundle object";
  const payloadType = envelope["payloadType"];
  if (typeof payloadType !== "string" || payloadType.length === 0) {
    return "DSSE envelope has no string payloadType";
  }
  const payload = decodeBase64Strict(envelope["payload"]);
  if (payload === undefined) return "DSSE payload is not canonical base64";
  if (payload.length > MAX_PAYLOAD_BYTES) {
    return `DSSE payload is ${payload.length} bytes, over the ${MAX_PAYLOAD_BYTES}-byte limit`;
  }
  const rawSignatures = envelope["signatures"];
  if (!Array.isArray(rawSignatures) || rawSignatures.length === 0) {
    return "DSSE envelope carries no signatures";
  }
  if (rawSignatures.length > MAX_SIGNATURES) {
    return `DSSE envelope carries ${rawSignatures.length} signatures, over the ${MAX_SIGNATURES} limit`;
  }
  const signatures: Envelope["signatures"] = [];
  for (const [i, raw] of rawSignatures.entries()) {
    if (!isRecord(raw)) return `DSSE signature ${i} is not an object`;
    const sig = decodeBase64Strict(raw["sig"]);
    if (sig === undefined) return `DSSE signature ${i} is not canonical base64`;
    const entry: { keyid?: string; sig: Buffer } = { sig };
    if (typeof raw["keyid"] === "string" && raw["keyid"].length > 0) entry.keyid = raw["keyid"];
    signatures.push(entry);
  }
  const parsed: Envelope = { payloadType, payload, signatures, hasTlogEntries };
  if (certificateDer !== undefined) parsed.certificateDer = certificateDer;
  return parsed;
}

function verifyWithKey(key: KeyObject, pae: Buffer, sig: Buffer): boolean {
  try {
    switch (key.asymmetricKeyType) {
      case "ed25519":
      case "ed448":
        return cryptoVerify(null, pae, key, sig);
      case "ec":
        return cryptoVerify("sha256", pae, { key, dsaEncoding: "der" }, sig);
      case "rsa":
      case "rsa-pss":
        return cryptoVerify("sha256", pae, key, sig);
      default:
        return false;
    }
  } catch {
    return false;
  }
}

/** "sha512-<base64>" → { alg: "sha512", hex } or undefined when malformed. */
export function integrityDigest(integrity: string): { alg: string; hex: string } | undefined {
  const dash = integrity.indexOf("-");
  if (dash <= 0) return undefined;
  const alg = integrity.slice(0, dash).toLowerCase();
  if (!["sha1", "sha256", "sha384", "sha512"].includes(alg)) return undefined;
  const bytes = decodeBase64Strict(integrity.slice(dash + 1).split("?")[0]);
  if (bytes === undefined) return undefined;
  return { alg, hex: bytes.toString("hex") };
}

/** Subject names that legitimately name this package (purl + plain forms). */
function expectedSubjectNames(name: string, version?: string): Set<string> {
  const names = new Set<string>([name]);
  if (version) {
    names.add(`${name}@${version}`);
    names.add(`pkg:npm/${name}@${version}`);
    // npm encodes the scope marker in provenance subject purls.
    names.add(`pkg:npm/${encodeURIComponent(name).replace(/%2F/gi, "/")}@${version}`);
    names.add(`pkg:npm/${encodeURIComponent(name)}@${version}`);
  }
  return names;
}

function subjectMatches(
  subject: AttestationSubject,
  options: VerifyAttestationOptions,
): { ok: boolean; reason?: string } {
  const names = options.expectedSubjectName !== undefined
    ? new Set([options.expectedSubjectName])
    : options.expectedPackage !== undefined
      ? expectedSubjectNames(options.expectedPackage.name, options.expectedPackage.version)
      : undefined;
  let decoded = subject.name;
  try {
    decoded = decodeURIComponent(subject.name);
  } catch {
    // Keep the raw name; it simply will not match an expected form.
  }
  if (names !== undefined && !names.has(subject.name) && !names.has(decoded)) {
    return { ok: false, reason: `subject "${subject.name}" does not name the expected package` };
  }
  if (options.expectedIntegrity !== undefined) {
    const expected = integrityDigest(options.expectedIntegrity);
    if (expected === undefined) {
      return { ok: false, reason: `lockfile integrity "${options.expectedIntegrity}" is not a parseable digest` };
    }
    const actual = subject.digest[expected.alg];
    if (actual === undefined) {
      const offered = Object.keys(subject.digest).join(", ") || "none";
      return {
        ok: false,
        reason: `subject "${subject.name}" carries no ${expected.alg} digest to compare with the lockfile (offered: ${offered})`,
      };
    }
    if (actual.toLowerCase() !== expected.hex) {
      return {
        ok: false,
        reason: `subject "${subject.name}" ${expected.alg} digest ${actual.toLowerCase()} != lockfile integrity digest ${expected.hex}`,
      };
    }
  }
  return { ok: true };
}

/**
 * Verify one supplied attestation offline. Never throws on attestation
 * content — every defect is a named failure in the verdict. (A malformed
 * pinned key is a caller error and also reported, as signature-invalid
 * with the parse reason, rather than crashing the scan.)
 */
export function verifyAttestation(
  input: unknown,
  options: VerifyAttestationOptions = {},
): AttestationVerdict {
  const failures: AttestationFailureCode[] = [];
  const reasons: string[] = [];
  const unsupported: string[] = [];
  const add = (code: AttestationFailureCode, reason: string): void => {
    // failures/reasons stay index-aligned; repeat codes merge their detail.
    const existing = failures.indexOf(code);
    if (existing === -1) {
      failures.push(code);
      reasons.push(reason);
    } else {
      reasons[existing] = `${reasons[existing]}; ${reason}`;
    }
  };

  const parsed = parseEnvelope(input);
  if (typeof parsed === "string") {
    return {
      ok: false,
      failures: ["attestation-malformed"],
      reasons: [parsed],
      subjects: [],
      unsupported,
    };
  }
  if (parsed.hasTlogEntries) unsupported.push("rekor-transparency-log-not-verified");
  if (parsed.certificateDer !== undefined) {
    unsupported.push("certificate-chain-not-verified", "signing-time-not-verified");
  }

  if (parsed.payloadType !== DSSE_PAYLOAD_TYPE) {
    add(
      "attestation-malformed",
      `payloadType "${parsed.payloadType}" is not ${DSSE_PAYLOAD_TYPE}`,
    );
  }

  // --- Signature: pinned keys first; bundle certificate only on opt-in. ---
  const pae = dssePae(parsed.payloadType, parsed.payload);
  let trust: AttestationVerdict["trust"];
  const pinnedKeys: KeyObject[] = [];
  for (const pem of options.publicKeysPem ?? []) {
    try {
      pinnedKeys.push(createPublicKey(pem));
    } catch {
      add("attestation-signature-invalid", "a pinned public key could not be parsed as PEM/SPKI");
    }
  }
  const tryKeys = (keys: readonly KeyObject[]): boolean =>
    keys.some((key) => parsed.signatures.some((s) => verifyWithKey(key, pae, s.sig)));

  if (pinnedKeys.length > 0) {
    if (tryKeys(pinnedKeys)) trust = "pinned-key";
    else {
      add(
        "attestation-signature-invalid",
        "no DSSE signature verifies against the pinned public key(s) over the recomputed PAE",
      );
    }
  } else if (parsed.certificateDer !== undefined && options.allowBundleCertificate === true) {
    let cert: X509Certificate | undefined;
    try {
      cert = new X509Certificate(parsed.certificateDer);
    } catch {
      add("attestation-malformed", "bundle leaf certificate is not parseable X.509 DER");
    }
    if (cert !== undefined) {
      if (tryKeys([cert.publicKey])) trust = "bundle-certificate-unverified-chain";
      else {
        add(
          "attestation-signature-invalid",
          "no DSSE signature verifies against the bundle leaf certificate key over the recomputed PAE",
        );
      }
      if (options.expectedIdentity !== undefined) {
        const sans = (cert.subjectAltName ?? "")
          .split(",")
          .map((entry) => entry.trim().replace(/^(URI|email|DNS):/, ""));
        if (!sans.includes(options.expectedIdentity)) {
          add(
            "attestation-identity-mismatch",
            `certificate SANs [${sans.join(", ") || "none"}] do not include expected identity "${options.expectedIdentity}"`,
          );
        }
      }
    }
  } else {
    add(
      "attestation-signature-invalid",
      parsed.certificateDer !== undefined
        ? "no pinned public key supplied and the bundle certificate chain is not verified offline; pin a key or explicitly allow the bundle certificate"
        : "no pinned public key supplied to verify the DSSE signature against",
    );
    if (options.expectedIdentity !== undefined) {
      add(
        "attestation-identity-mismatch",
        "expectedIdentity cannot be checked without the bundle certificate path",
      );
    }
  }

  // --- Statement: in-toto shape, predicate allowlist, subject binding. ---
  let statement: unknown;
  try {
    statement = JSON.parse(parsed.payload.toString("utf8")) as unknown;
  } catch {
    add("attestation-malformed", "DSSE payload is not valid JSON");
  }
  let predicateType: string | undefined;
  const subjects: AttestationSubject[] = [];
  if (isRecord(statement)) {
    const statementType = statement["_type"];
    if (typeof statementType !== "string" || !IN_TOTO_STATEMENT_TYPES.has(statementType)) {
      add(
        "attestation-malformed",
        `statement _type ${JSON.stringify(statementType)} is not an in-toto Statement type`,
      );
    }
    if (typeof statement["predicateType"] === "string") {
      predicateType = statement["predicateType"];
      const allowed = options.allowedPredicateTypes ?? DEFAULT_ALLOWED_PREDICATE_TYPES;
      if (!allowed.includes(predicateType)) {
        add(
          "attestation-predicate-unsupported",
          `predicateType "${predicateType}" is not on the allowlist [${allowed.join(", ")}]`,
        );
      }
    } else {
      add("attestation-malformed", "in-toto statement has no string predicateType");
    }
    const rawSubjects = statement["subject"];
    if (!Array.isArray(rawSubjects) || rawSubjects.length === 0) {
      add("attestation-malformed", "in-toto statement carries no subjects");
    } else {
      for (const raw of rawSubjects) {
        if (!isRecord(raw) || typeof raw["name"] !== "string" || !isRecord(raw["digest"])) {
          add("attestation-malformed", "in-toto subject lacks a name or digest object");
          continue;
        }
        const digest: Record<string, string> = {};
        for (const [alg, value] of Object.entries(raw["digest"])) {
          if (typeof value === "string") digest[alg.toLowerCase()] = value;
        }
        subjects.push({ name: raw["name"], digest });
      }
    }
    if (
      subjects.length > 0 &&
      (options.expectedPackage !== undefined ||
        options.expectedSubjectName !== undefined ||
        options.expectedIntegrity !== undefined)
    ) {
      const results = subjects.map((s) => subjectMatches(s, options));
      if (!results.some((r) => r.ok)) {
        add(
          "attestation-subject-mismatch",
          results.map((r) => r.reason).filter(Boolean).join("; "),
        );
      }
    }
  } else if (statement !== undefined) {
    add("attestation-malformed", "DSSE payload JSON is not an in-toto statement object");
  }

  const verdict: AttestationVerdict = {
    ok: failures.length === 0,
    failures,
    reasons,
    subjects,
    unsupported,
  };
  if (predicateType !== undefined) verdict.predicateType = predicateType;
  if (trust !== undefined && failures.length === 0) verdict.trust = trust;
  return verdict;
}

const ATTESTATION_INPUT_KEYS: ReadonlySet<string> = new Set([
  "bundle",
  "envelope",
  "publicKeyPem",
  "publicKeysPem",
  "expectedIdentity",
  "allowBundleCertificate",
  "allowedPredicateTypes",
]);

/**
 * Parse the `--attestations` file shape: a record keyed by package name.
 * Each value is either a raw envelope/bundle or a wrapper carrying the
 * bundle plus its trust anchor. Malformed shapes fail closed (throw),
 * because silently dropping an attestation would scan ungated.
 */
export function parseAttestationsFile(input: unknown): Record<string, AttestationInput> {
  if (!isRecord(input)) {
    fail("attestations file must be a JSON object keyed by package name");
  }
  const out: Record<string, AttestationInput> = {};
  for (const [name, raw] of Object.entries(input)) {
    if (!isRecord(raw)) fail(`attestation for "${name}" is not an object`);
    const isRawEnvelope = "payload" in raw || "dsseEnvelope" in raw;
    if (isRawEnvelope) {
      out[name] = { bundle: raw };
      continue;
    }
    for (const key of Object.keys(raw)) {
      if (!ATTESTATION_INPUT_KEYS.has(key)) {
        fail(`attestation for "${name}" has unknown key "${key}"`);
      }
    }
    if (raw["bundle"] === undefined && raw["envelope"] === undefined) {
      fail(`attestation for "${name}" carries neither "bundle" nor "envelope"`);
    }
    const entry: AttestationInput = {};
    if (raw["bundle"] !== undefined) entry.bundle = raw["bundle"];
    if (raw["envelope"] !== undefined) entry.envelope = raw["envelope"];
    if (raw["publicKeyPem"] !== undefined) {
      if (typeof raw["publicKeyPem"] !== "string") fail(`attestation for "${name}": publicKeyPem must be a string`);
      entry.publicKeyPem = raw["publicKeyPem"];
    }
    if (raw["publicKeysPem"] !== undefined) {
      if (!Array.isArray(raw["publicKeysPem"]) || raw["publicKeysPem"].some((k) => typeof k !== "string")) {
        fail(`attestation for "${name}": publicKeysPem must be an array of PEM strings`);
      }
      entry.publicKeysPem = raw["publicKeysPem"] as string[];
    }
    if (raw["expectedIdentity"] !== undefined) {
      if (typeof raw["expectedIdentity"] !== "string") fail(`attestation for "${name}": expectedIdentity must be a string`);
      entry.expectedIdentity = raw["expectedIdentity"];
    }
    if (raw["allowBundleCertificate"] !== undefined) {
      if (typeof raw["allowBundleCertificate"] !== "boolean") {
        fail(`attestation for "${name}": allowBundleCertificate must be a boolean`);
      }
      entry.allowBundleCertificate = raw["allowBundleCertificate"];
    }
    if (raw["allowedPredicateTypes"] !== undefined) {
      if (
        !Array.isArray(raw["allowedPredicateTypes"]) ||
        raw["allowedPredicateTypes"].some((k) => typeof k !== "string")
      ) {
        fail(`attestation for "${name}": allowedPredicateTypes must be an array of strings`);
      }
      entry.allowedPredicateTypes = raw["allowedPredicateTypes"] as string[];
    }
    out[name] = entry;
  }
  return out;
}
