/**
 * Dependency-confusion detection.
 *
 * The attack: a project depends on an internal package (typically under a
 * private scope like `@acme/...`, sometimes an unscoped internal name)
 * that is served by a private registry. If the scope is not pinned to
 * that registry in `.npmrc`, the installer falls back to the public npm
 * registry, where anyone can publish a same-named package with a higher
 * version and have it installed instead. The lockfile then records a
 * public-registry tarball for what was supposed to be internal code.
 *
 * This module checks the three places the truth is recorded, offline:
 * 1. the lockfile `resolved` URL of every declared-private package —
 *    a public-registry host is the attack already landed (high);
 * 2. the `.npmrc` scope→registry mapping — a private scope mapped to a
 *    public registry, or not mapped at all while the default registry
 *    is public, leaves the next install exposed (high / medium);
 * 3. the expected private registry list, when supplied — a private
 *    package resolving from some other host is a mismatch (medium).
 *
 * Honest boundary: this cannot tell whether a same-named package exists
 * on the public registry today (that needs a network lookup), and it
 * only protects names/scopes the caller declares private. `.npmrc`
 * parsing extracts registry lines only; auth tokens and other settings
 * are never read into evidence or error messages.
 */

export interface DependencyConfusionPolicy {
  /** Private scopes, e.g. ["@acme"]. Every package under them is internal. */
  privateScopes?: readonly string[];
  /** Individual internal package names (scoped or unscoped). */
  privatePackages?: readonly string[];
  /**
   * Registry base URLs internal packages are expected to resolve from,
   * e.g. ["https://npm.acme.example/"]. When omitted, any non-public
   * host passes the origin check.
   */
  privateRegistries?: readonly string[];
  /**
   * Hosts treated as public registries. Defaults to ["registry.npmjs.org"].
   * Add mirrors (e.g. registry.yarnpkg.com) if your installs use them.
   */
  publicRegistryHosts?: readonly string[];
}

export interface ParsedNpmrc {
  /** Value of the bare `registry=` key, when present. */
  defaultRegistry?: string;
  /** Scope (with @) → registry base URL, from `@scope:registry=` lines. */
  scopeRegistries: Record<string, string>;
}

export type ConfusionRuleId =
  | "dependency-confusion"
  | "private-registry-unpinned"
  | "private-registry-mismatch";

export interface ConfusionFinding {
  ruleId: ConfusionRuleId;
  severity: "high" | "medium";
  packageName: string;
  version?: string;
  evidence: string;
  message: string;
}

export interface ConfusionEntry {
  name: string;
  version?: string;
  resolved?: string;
}

const DEFAULT_PUBLIC_HOSTS = ["registry.npmjs.org"] as const;
const SCOPE_RE = /^@[a-z0-9][a-z0-9._-]*$/;
const NAME_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const POLICY_KEYS = new Set([
  "privateScopes",
  "privatePackages",
  "privateRegistries",
  "publicRegistryHosts",
]);

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

/** Parse and validate a registry base URL. Credentials are rejected, never echoed. */
function registryUrl(raw: unknown, what: string): URL {
  if (typeof raw !== "string" || raw.length === 0) {
    fail(`${what} must be a non-empty registry URL string`);
  }
  if (raw.includes("${")) {
    fail(`${what} contains an environment-variable placeholder and cannot be verified offline`);
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    fail(`${what} is not a valid URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    fail(`${what} must be an http(s) registry URL`);
  }
  if (url.username !== "" || url.password !== "") {
    fail(`${what} must not embed credentials`);
  }
  return url;
}

function stringList(raw: unknown, what: string): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.some((v) => typeof v !== "string" || v.length === 0)) {
    fail(`${what} must be an array of non-empty strings`);
  }
  return [...new Set(raw as string[])];
}

/**
 * Validate a caller-supplied policy. Malformed policies throw instead of
 * silently disabling the gate: a typo'd scope must not scan clean.
 */
export function parseDependencyConfusionPolicy(
  raw: unknown,
): Required<Omit<DependencyConfusionPolicy, "privateRegistries">> & {
  privateRegistries: string[];
} {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    fail("dependency-confusion policy must be an object");
  }
  for (const key of Object.keys(raw)) {
    if (!POLICY_KEYS.has(key)) fail(`unknown dependency-confusion policy key "${key}"`);
  }
  const policy = raw as DependencyConfusionPolicy;
  const privateScopes = stringList(policy.privateScopes, "privateScopes");
  for (const scope of privateScopes) {
    if (!SCOPE_RE.test(scope)) fail(`privateScopes entry "${scope}" is not a valid npm scope (@name)`);
  }
  const privatePackages = stringList(policy.privatePackages, "privatePackages");
  for (const name of privatePackages) {
    if (!NAME_RE.test(name)) fail(`privatePackages entry "${name}" is not a valid npm package name`);
  }
  if (privateScopes.length === 0 && privatePackages.length === 0) {
    fail("dependency-confusion policy declares no privateScopes or privatePackages; nothing would be checked");
  }
  const privateRegistries = stringList(policy.privateRegistries, "privateRegistries")
    .map((r) => registryUrl(r, "privateRegistries entry").href);
  const publicRegistryHosts = policy.publicRegistryHosts === undefined
    ? [...DEFAULT_PUBLIC_HOSTS]
    : stringList(policy.publicRegistryHosts, "publicRegistryHosts")
        .map((h) => h.toLowerCase());
  if (publicRegistryHosts.length === 0) {
    fail("publicRegistryHosts must not be empty; the public registry is the confusion source");
  }
  for (const registry of privateRegistries) {
    if (publicRegistryHosts.includes(new URL(registry).host.toLowerCase())) {
      fail("a privateRegistries host is also listed as a public registry host; the policy contradicts itself");
    }
  }
  return { privateScopes, privatePackages, privateRegistries, publicRegistryHosts };
}

/**
 * Extract registry configuration from `.npmrc` text. Only `registry=` and
 * `@scope:registry=` lines are read; every other line (auth tokens
 * included) is ignored and never surfaces in output. Conflicting
 * duplicate mappings fail closed.
 */
export function parseNpmrc(text: string): ParsedNpmrc {
  if (typeof text !== "string") fail(".npmrc content must be a string");
  const out: ParsedNpmrc = { scopeRegistries: {} };
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (key === "registry") {
      const href = registryUrl(value, ".npmrc registry").href;
      if (out.defaultRegistry !== undefined && out.defaultRegistry !== href) {
        fail(".npmrc declares conflicting default registry values");
      }
      out.defaultRegistry = href;
    } else if (key.startsWith("@") && key.endsWith(":registry")) {
      const scope = key.slice(0, -":registry".length);
      if (!SCOPE_RE.test(scope)) fail(`.npmrc registry mapping for invalid scope "${scope}"`);
      const href = registryUrl(value, `.npmrc ${scope}:registry`).href;
      const existing = out.scopeRegistries[scope];
      if (existing !== undefined && existing !== href) {
        fail(`.npmrc declares conflicting registry values for scope ${scope}`);
      }
      out.scopeRegistries[scope] = href;
    }
    // All other keys (auth tokens, always-auth, ...) are deliberately
    // not read: they are secrets or irrelevant to origin pinning.
  }
  return out;
}

function scopeOf(name: string): string | undefined {
  if (!name.startsWith("@")) return undefined;
  const slash = name.indexOf("/");
  return slash === -1 ? undefined : name.slice(0, slash);
}

function hostOf(urlText: string): string | undefined {
  try {
    return new URL(urlText).host.toLowerCase();
  } catch {
    return undefined;
  }
}

/**
 * Evaluate locked entries against a private-name policy and, when
 * supplied, the project's `.npmrc`. Pure and offline.
 */
export function checkDependencyConfusion(
  entries: readonly ConfusionEntry[],
  policy: DependencyConfusionPolicy,
  npmrc?: ParsedNpmrc,
): ConfusionFinding[] {
  const parsed = parseDependencyConfusionPolicy(policy);
  const publicHosts = new Set(parsed.publicRegistryHosts);
  const privateHosts = new Set(parsed.privateRegistries.map((r) => new URL(r).host.toLowerCase()));
  const isPrivate = (name: string): boolean =>
    parsed.privatePackages.includes(name) ||
    (scopeOf(name) !== undefined && parsed.privateScopes.includes(scopeOf(name) as string));

  const findings: ConfusionFinding[] = [];
  const push = (
    ruleId: ConfusionRuleId,
    severity: "high" | "medium",
    entry: ConfusionEntry,
    evidence: string,
    message: string,
  ): void => {
    const f: ConfusionFinding = { ruleId, severity, packageName: entry.name, evidence, message };
    if (entry.version) f.version = entry.version;
    findings.push(f);
  };

  // Config-level: a private scope explicitly mapped to a public registry
  // exposes every future install, even if today's lockfile is clean.
  if (npmrc !== undefined) {
    for (const scope of parsed.privateScopes) {
      const mapped = npmrc.scopeRegistries[scope];
      if (mapped !== undefined && publicHosts.has(hostOf(mapped) ?? "")) {
        push(
          "dependency-confusion", "high", { name: `${scope}/*` },
          `.npmrc maps ${scope}:registry to public registry ${mapped}`,
          `Private scope ${scope} is pinned to the public registry; anyone can publish ${scope} packages there and have them installed.`,
        );
      }
    }
  }

  for (const entry of entries) {
    if (!isPrivate(entry.name)) continue;
    const scope = scopeOf(entry.name);
    const resolvedHost = entry.resolved ? hostOf(entry.resolved) : undefined;

    if (entry.resolved !== undefined && resolvedHost !== undefined && publicHosts.has(resolvedHost)) {
      push(
        "dependency-confusion", "high", entry,
        `resolved: ${entry.resolved} (public registry host ${resolvedHost})`,
        `${entry.name} is declared private but the lockfile resolves it from the public registry; this is the dependency-confusion shape — verify who published that tarball.`,
      );
      continue;
    }
    if (
      entry.resolved !== undefined && resolvedHost !== undefined &&
      privateHosts.size > 0 && !privateHosts.has(resolvedHost)
    ) {
      push(
        "private-registry-mismatch", "medium", entry,
        `resolved: ${entry.resolved}; expected private registry host(s): ${[...privateHosts].join(", ")}`,
        `${entry.name} is declared private but resolves from ${resolvedHost}, which is not an expected private registry.`,
      );
    }
    if (entry.resolved === undefined) {
      push(
        "private-registry-mismatch", "medium", entry,
        "no resolved URL in lockfile entry",
        `${entry.name} is declared private but the lockfile records no resolved URL, so its origin cannot be verified.`,
      );
    }

    // Pinning: will the next `npm install` still fetch this name from
    // the private registry, or can the public registry shadow it?
    if (npmrc !== undefined) {
      if (scope !== undefined && parsed.privateScopes.includes(scope)) {
        const mapped = npmrc.scopeRegistries[scope];
        if (mapped === undefined) {
          const fallback = npmrc.defaultRegistry;
          const fallbackHost = fallback ? hostOf(fallback) : undefined;
          const fallbackIsPrivate = fallbackHost !== undefined && privateHosts.has(fallbackHost);
          if (!fallbackIsPrivate) {
            push(
              "private-registry-unpinned", "medium", entry,
              fallback
                ? `.npmrc has no ${scope}:registry mapping; default registry is ${fallback}`
                : `.npmrc has no ${scope}:registry mapping and no default registry (npm defaults to the public registry)`,
              `${entry.name} is under private scope ${scope}, but .npmrc does not pin that scope to a private registry; a public package with this name and a higher version would be installed instead.`,
            );
          }
        } else if (
          privateHosts.size > 0 && !privateHosts.has(hostOf(mapped) ?? "") &&
          !publicHosts.has(hostOf(mapped) ?? "")
        ) {
          push(
            "private-registry-mismatch", "medium", entry,
            `.npmrc maps ${scope}:registry to ${mapped}; expected private registry host(s): ${[...privateHosts].join(", ")}`,
            `Private scope ${scope} is pinned to ${hostOf(mapped)}, which is not an expected private registry.`,
          );
        }
      } else if (scope === undefined) {
        // Unscoped internal names cannot be pinned by scope; only a
        // private default registry protects them.
        const fallbackHost = npmrc.defaultRegistry ? hostOf(npmrc.defaultRegistry) : undefined;
        const protectedByDefault = fallbackHost !== undefined &&
          (privateHosts.size > 0 ? privateHosts.has(fallbackHost) : !publicHosts.has(fallbackHost));
        if (!protectedByDefault) {
          push(
            "private-registry-unpinned", "medium", entry,
            npmrc.defaultRegistry
              ? `unscoped private name; .npmrc default registry is ${npmrc.defaultRegistry}`
              : "unscoped private name; .npmrc sets no default registry (npm defaults to the public registry)",
            `${entry.name} is an unscoped private name, so no scope mapping can pin it; with a public default registry anyone can claim this name publicly and shadow the internal package.`,
          );
        }
      }
    }
  }
  return findings;
}
