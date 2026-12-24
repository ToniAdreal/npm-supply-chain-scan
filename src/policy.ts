/**
 * License-policy and provenance-signal evaluation.
 *
 * The SPDX support here is a deliberate subset: single license ids combined
 * with AND / OR and parentheses. `WITH` exceptions, `+` or-later suffixes
 * beyond the id itself, and LicenseRef ids are not interpreted; an
 * expression using them fails to parse and is reported as an unknown
 * license instead of being silently waved through.
 *
 * Provenance here is a metadata signal check (is an attestation declared,
 * and does its source repository agree with the declared repository?). It
 * is not cryptographic verification of the attestation bundle.
 */

export type UnknownLicenseAction = "allow" | "warn" | "deny";
export type CopyleftAction = "allow" | "warn" | "deny";

export interface LicensePolicy {
  /** If non-empty, only these SPDX ids pass (deny still wins on overlap). */
  allow?: readonly string[];
  /** SPDX ids that always fail, even inside an OR branch that is chosen. */
  deny?: readonly string[];
  /** What to do with a license id this scanner does not recognize. Default "warn". */
  unknown?: UnknownLicenseAction;
  /** What to do with copyleft licenses not explicitly allowed. Default "warn". */
  copyleft?: CopyleftAction;
  /** Flag packages whose registry metadata declares no provenance attestation. */
  requireProvenance?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: invalid license policy: ${message}`);
}

const SPDX_ID = /^[A-Za-z0-9][A-Za-z0-9.+-]*$/;

function parseIdList(value: unknown, field: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) fail(`"${field}" must be an array of SPDX license ids`);
  const ids: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !SPDX_ID.test(item)) {
      fail(`"${field}" entries must be SPDX license ids, got ${JSON.stringify(item)}`);
    }
    if (ids.includes(item)) fail(`"${field}" lists "${item}" twice`);
    ids.push(item);
  }
  return ids;
}

/**
 * Validate an untrusted policy object (for example parsed JSON from a
 * policy file). Malformed policies fail closed with a named error: a
 * typo'd key must never silently disable the gate it was meant to set.
 */
export function parseLicensePolicy(value: unknown): LicensePolicy {
  if (!isRecord(value)) fail("policy must be a JSON object");
  const known = new Set(["allow", "deny", "unknown", "copyleft", "requireProvenance"]);
  for (const key of Object.keys(value)) {
    if (!known.has(key)) fail(`unknown key "${key}" (expected one of ${[...known].join(", ")})`);
  }
  const policy: LicensePolicy = {};
  const allow = parseIdList(value["allow"], "allow");
  if (allow !== undefined) policy.allow = allow;
  const deny = parseIdList(value["deny"], "deny");
  if (deny !== undefined) policy.deny = deny;
  for (const id of allow ?? []) {
    if ((deny ?? []).includes(id)) fail(`"${id}" is in both "allow" and "deny"`);
  }
  const unknown = value["unknown"];
  if (unknown !== undefined) {
    if (unknown !== "allow" && unknown !== "warn" && unknown !== "deny") {
      fail(`"unknown" must be "allow", "warn", or "deny", got ${JSON.stringify(unknown)}`);
    }
    policy.unknown = unknown;
  }
  const copyleft = value["copyleft"];
  if (copyleft !== undefined) {
    if (copyleft !== "allow" && copyleft !== "warn" && copyleft !== "deny") {
      fail(`"copyleft" must be "allow", "warn", or "deny", got ${JSON.stringify(copyleft)}`);
    }
    policy.copyleft = copyleft;
  }
  const requireProvenance = value["requireProvenance"];
  if (requireProvenance !== undefined) {
    if (typeof requireProvenance !== "boolean") {
      fail(`"requireProvenance" must be a boolean, got ${JSON.stringify(requireProvenance)}`);
    }
    policy.requireProvenance = requireProvenance;
  }
  return policy;
}

/** SPDX ids this scanner recognizes, with their copyleft category. */
const PERMISSIVE_LICENSES = [
  "MIT", "MIT-0", "ISC", "Apache-2.0", "BSD-1-Clause", "BSD-2-Clause",
  "BSD-3-Clause", "0BSD", "CC0-1.0", "Unlicense", "Zlib", "BSL-1.0",
  "Python-2.0", "Artistic-2.0", "MS-PL", "BlueOak-1.0.0", "WTFPL",
  "CC-BY-4.0", "OFL-1.1",
] as const;

// Copyleft (strong and weak; the category is a policy signal, not legal
// advice about any specific license's obligations). Includes deprecated
// SPDX ids still seen in older package.json files.
const COPYLEFT_LICENSES = [
  "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
  "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only",
  "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
  "AGPL-3.0-only", "AGPL-3.0-or-later", "MPL-2.0", "EPL-1.0", "EPL-2.0",
  "EUPL-1.2", "CC-BY-SA-4.0", "MS-RL", "CDDL-1.0",
  "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0",
] as const;

const KNOWN_LICENSES: ReadonlyMap<string, { copyleft: boolean }> = new Map([
  ...PERMISSIVE_LICENSES.map((id): [string, { copyleft: boolean }] => [id, { copyleft: false }]),
  ...COPYLEFT_LICENSES.map((id): [string, { copyleft: boolean }] => [id, { copyleft: true }]),
]);

export function isKnownLicense(id: string): boolean {
  return KNOWN_LICENSES.has(id);
}

export function isCopyleftLicense(id: string): boolean {
  return KNOWN_LICENSES.get(id)?.copyleft === true;
}

type Expr =
  | { kind: "license"; id: string }
  | { kind: "and" | "or"; left: Expr; right: Expr };

/**
 * Parse the supported SPDX subset. Returns null for anything outside it
 * (empty string, dangling operator, unbalanced parentheses, lowercase
 * operators, WITH exceptions) so callers report it as unknown rather
 * than guessing.
 */
export function parseSpdxExpression(expression: string): Expr | null {
  const tokens = expression.match(/\(|\)|[^\s()]+/g) ?? [];
  let pos = 0;
  const peek = (): string | undefined => tokens[pos];

  function parseOr(): Expr | null {
    let left = parseAnd();
    if (left === null) return null;
    while (peek() === "OR") {
      pos += 1;
      const right = parseAnd();
      if (right === null) return null;
      left = { kind: "or", left, right };
    }
    return left;
  }
  function parseAnd(): Expr | null {
    let left = parseAtom();
    if (left === null) return null;
    while (peek() === "AND") {
      pos += 1;
      const right = parseAtom();
      if (right === null) return null;
      left = { kind: "and", left, right };
    }
    return left;
  }
  function parseAtom(): Expr | null {
    const token = peek();
    if (token === undefined) return null;
    if (token === "(") {
      pos += 1;
      const inner = parseOr();
      if (inner === null || peek() !== ")") return null;
      pos += 1;
      return inner;
    }
    if (token === "AND" || token === "OR" || token === ")" || !SPDX_ID.test(token)) {
      return null;
    }
    pos += 1;
    return { kind: "license", id: token };
  }

  const expr = parseOr();
  if (expr === null || pos !== tokens.length) return null;
  return expr;
}

export type LicenseVerdictStatus = "allowed" | "denied" | "unknown";

export interface LicenseVerdict {
  status: LicenseVerdictStatus;
  /** Every license id named in the expression, in order, deduplicated. */
  licenses: string[];
  /** Ids in the expression this scanner does not recognize. */
  unknownLicenses: string[];
  /**
   * Copyleft ids that apply no matter which OR branch is chosen. Empty
   * for "(GPL-3.0-only OR MIT)": choosing MIT avoids the copyleft terms.
   */
  unavoidableCopyleft: string[];
  /** Human-readable reasons, one per deciding leaf, for report evidence. */
  reasons: string[];
}

interface NodeVerdict {
  status: LicenseVerdictStatus;
  unavoidableCopyleft: Set<string>;
  reasons: string[];
}

function leafVerdict(id: string, policy: LicensePolicy): NodeVerdict {
  const copyleft = isCopyleftLicense(id);
  const unavoidable = new Set(copyleft ? [id] : []);
  if ((policy.deny ?? []).includes(id)) {
    return { status: "denied", unavoidableCopyleft: unavoidable, reasons: [`${id} is on the policy deny list`] };
  }
  const explicitlyAllowed = (policy.allow ?? []).includes(id);
  if (explicitlyAllowed) {
    return { status: "allowed", unavoidableCopyleft: unavoidable, reasons: [`${id} is on the policy allow list`] };
  }
  if (!isKnownLicense(id)) {
    const action = policy.unknown ?? "warn";
    if (action === "allow") {
      return { status: "allowed", unavoidableCopyleft: unavoidable, reasons: [`${id} is unrecognized and policy allows unknown licenses`] };
    }
    return {
      status: action === "deny" ? "denied" : "unknown",
      unavoidableCopyleft: unavoidable,
      reasons: [`${id} is not a recognized SPDX license id`],
    };
  }
  if (copyleft && (policy.copyleft ?? "warn") === "deny") {
    return { status: "denied", unavoidableCopyleft: unavoidable, reasons: [`${id} is copyleft and policy denies copyleft licenses`] };
  }
  if ((policy.allow ?? []).length > 0) {
    return { status: "denied", unavoidableCopyleft: unavoidable, reasons: [`${id} is not on the policy allow list`] };
  }
  return { status: "allowed", unavoidableCopyleft: unavoidable, reasons: [`${id} passes the policy`] };
}

function evaluate(expr: Expr, policy: LicensePolicy): NodeVerdict {
  if (expr.kind === "license") return leafVerdict(expr.id, policy);
  const left = evaluate(expr.left, policy);
  const right = evaluate(expr.right, policy);
  if (expr.kind === "and") {
    // AND: every term applies, so the worst branch decides and copyleft
    // from either side is unavoidable.
    const status: LicenseVerdictStatus =
      left.status === "denied" || right.status === "denied"
        ? "denied"
        : left.status === "unknown" || right.status === "unknown"
          ? "unknown"
          : "allowed";
    return {
      status,
      unavoidableCopyleft: new Set([...left.unavoidableCopyleft, ...right.unavoidableCopyleft]),
      reasons: [...left.reasons, ...right.reasons],
    };
  }
  // OR: the licensee chooses a branch, so one allowed branch passes.
  // Copyleft is unavoidable only if every choosable branch carries it.
  if (left.status === "allowed" || right.status === "allowed") {
    const choosable = [left, right].filter((v) => v.status === "allowed");
    const unavoidable = new Set(
      [...(choosable[0]?.unavoidableCopyleft ?? [])].filter((id) =>
        choosable.every((v) => v.unavoidableCopyleft.has(id)),
      ),
    );
    return {
      status: "allowed",
      unavoidableCopyleft: unavoidable,
      reasons: [...left.reasons, ...right.reasons],
    };
  }
  const status: LicenseVerdictStatus =
    left.status === "unknown" || right.status === "unknown" ? "unknown" : "denied";
  return {
    status,
    unavoidableCopyleft: new Set(
      [...left.unavoidableCopyleft].filter((id) => right.unavoidableCopyleft.has(id)),
    ),
    reasons: [...left.reasons, ...right.reasons],
  };
}

function collectIds(expr: Expr, into: string[]): void {
  if (expr.kind === "license") {
    if (!into.includes(expr.id)) into.push(expr.id);
    return;
  }
  collectIds(expr.left, into);
  collectIds(expr.right, into);
}

/**
 * Evaluate a declared license expression against a policy. An expression
 * outside the supported SPDX subset is "unknown", never allowed by
 * default: unparseable license text is exactly what a human should read.
 */
export function evaluateLicense(expression: string, policy: LicensePolicy): LicenseVerdict {
  const expr = parseSpdxExpression(expression);
  if (expr === null) {
    return {
      status: "unknown",
      licenses: [],
      unknownLicenses: [expression],
      unavoidableCopyleft: [],
      reasons: [`"${expression}" is not a parseable SPDX expression (supported subset: ids with AND/OR and parentheses)`],
    };
  }
  const licenses: string[] = [];
  collectIds(expr, licenses);
  const verdict = evaluate(expr, policy);
  return {
    status: verdict.status,
    licenses,
    unknownLicenses: licenses.filter((id) => !isKnownLicense(id)),
    unavoidableCopyleft: [...verdict.unavoidableCopyleft].sort(),
    reasons: verdict.reasons,
  };
}

/**
 * Normalize a repository reference for comparison: strip git+/ssh forms,
 * scheme, credentials, trailing .git and slashes, and lowercase the host
 * and path (GitHub paths are case-insensitive). Returns undefined when
 * the string does not look like a host/path reference at all.
 */
export function normalizeRepositoryRef(ref: string): string | undefined {
  let s = ref.trim();
  if (s.length === 0) return undefined;
  s = s.replace(/^git\+/, "");
  // scp-like SSH form: git@github.com:owner/repo.git
  const scp = /^[^@/]+@([^:/]+):(.+)$/.exec(s);
  if (scp && !s.includes("://")) {
    s = `${scp[1]}/${scp[2]}`;
  } else {
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
    s = s.replace(/^[^@/]+@/, ""); // strip userinfo
  }
  s = s.replace(/\.git$/i, "").replace(/\/+$/, "");
  if (!s.includes("/")) return undefined;
  return s.toLowerCase();
}
