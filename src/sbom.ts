import { isKnownLicense, parseSpdxExpression } from "./policy.js";
import {
  declaredLicenseOf,
  directDependencyNames,
  parseLockfile,
  type LockEntry,
  type RegistryMetadata,
} from "./scan.js";

/**
 * CycloneDX 1.5 SBOM export (deliberate subset).
 *
 * Emits the fields this scanner can actually evidence from the lockfile
 * and installed/registry metadata: component name/version, package-url,
 * declared licenses, integrity hashes converted to hex, distribution
 * URLs, and dependency edges. Fields with no source data are omitted and
 * named in an `npm-supply-chain-scan:omitted-fields` property instead of
 * being invented. This is not a full CycloneDX implementation: no
 * vulnerabilities, services, formulation, or cryptographic verification
 * of the hashes (they are transcribed from the lockfile, not recomputed
 * from tarballs).
 */

export interface SbomInput {
  /** Parsed package.json of the project (root component + direct deps). */
  packageJson?: unknown;
  /** Parsed package-lock.json (lockfileVersion 1, 2, or 3). Required. */
  lockfile: unknown;
  /** package.json objects read from node_modules, keyed by package name. */
  installedPackages?: Record<string, unknown>;
  /** Offline registry metadata fixtures, keyed by package name. */
  metadata?: Record<string, RegistryMetadata>;
  /** Timestamp stamped into metadata. Defaults to the current time. */
  now?: Date;
  /** Tool version stamped into metadata.tools. */
  toolVersion?: string;
}

export interface CycloneDxLicenseChoice {
  license?: { id?: string; name?: string };
  expression?: string;
}

export interface CycloneDxComponent {
  type: "library" | "application";
  "bom-ref": string;
  group?: string;
  name: string;
  version?: string;
  purl?: string;
  scope?: "required" | "optional";
  licenses?: CycloneDxLicenseChoice[];
  hashes?: { alg: string; content: string }[];
  externalReferences?: { type: "distribution"; url: string }[];
  properties?: { name: string; value: string }[];
}

export interface CycloneDxDependency {
  ref: string;
  dependsOn: string[];
}

export interface CycloneDxBom {
  bomFormat: "CycloneDX";
  specVersion: "1.5";
  version: 1;
  metadata: {
    timestamp: string;
    tools: { vendor: string; name: string; version: string }[];
    component?: CycloneDxComponent;
  };
  components: CycloneDxComponent[];
  dependencies: CycloneDxDependency[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/** Split a possibly-scoped npm name into CycloneDX group + name. */
export function splitScopedName(name: string): { group?: string; name: string } {
  if (name.startsWith("@")) {
    const slash = name.indexOf("/");
    if (slash > 1 && slash < name.length - 1) {
      return { group: name.slice(0, slash), name: name.slice(slash + 1) };
    }
  }
  return { name };
}

/** Package-url for an npm package: pkg:npm/%40scope/name@version. */
export function npmPurl(name: string, version?: string): string {
  const { group, name: bare } = splitScopedName(name);
  const path = group ? `${encodeURIComponent(group)}/${encodeURIComponent(bare)}` : encodeURIComponent(bare);
  return version ? `pkg:npm/${path}@${encodeURIComponent(version)}` : `pkg:npm/${path}`;
}

const INTEGRITY_ALGS: Record<string, { alg: string; hexLength: number }> = {
  sha1: { alg: "SHA-1", hexLength: 40 },
  sha256: { alg: "SHA-256", hexLength: 64 },
  sha384: { alg: "SHA-384", hexLength: 96 },
  sha512: { alg: "SHA-512", hexLength: 128 },
};

/**
 * Convert an npm integrity string ("sha512-<base64>") to a CycloneDX
 * hash ({ alg: "SHA-512", content: "<hex>" }). Returns undefined for
 * anything unrecognized or malformed — a hash we cannot transcribe
 * faithfully is omitted, never approximated.
 */
export function integrityToHash(
  integrity: string,
): { alg: string; content: string } | undefined {
  const dash = integrity.indexOf("-");
  if (dash <= 0) return undefined;
  const spec = INTEGRITY_ALGS[integrity.slice(0, dash).toLowerCase()];
  if (!spec) return undefined;
  const b64 = integrity.slice(dash + 1).split("?")[0] ?? "";
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return undefined;
  const hex = Buffer.from(b64, "base64").toString("hex");
  if (hex.length !== spec.hexLength) return undefined;
  return { alg: spec.alg, content: hex };
}

/**
 * License choices for a declared expression. A single recognized SPDX id
 * becomes { license: { id } }; a parseable compound expression stays an
 * expression; anything else is carried verbatim as a license name so a
 * human (or a downstream tool) sees exactly what the package declared.
 */
export function licenseChoices(expression: string): CycloneDxLicenseChoice[] {
  const trimmed = expression.trim();
  if (isKnownLicense(trimmed)) return [{ license: { id: trimmed } }];
  if (parseSpdxExpression(trimmed) !== null) return [{ expression: trimmed }];
  return [{ license: { name: trimmed } }];
}

function withOptionals(entry: RawEntry, raw: Record<string, unknown>): RawEntry {
  const version = asString(raw["version"]);
  if (version) entry.version = version;
  const resolved = asString(raw["resolved"]);
  if (resolved) entry.resolved = resolved;
  const integrity = asString(raw["integrity"]);
  if (integrity) entry.integrity = integrity;
  return entry;
}

interface RawEntry extends LockEntry {
  /** Lockfile path (v2/v3) or tree path (v1); drives edge resolution. */
  path: string;
  /** Declared dependency names from the lock entry, when present. */
  dependencyNames: string[];
}

/**
 * Lock entries with their paths and declared dependency names, which
 * parseLockfile drops. Malformed lockfiles fail closed via parseLockfile
 * first, so this walk only runs on shapes already accepted there.
 */
function rawEntries(lockfile: unknown): RawEntry[] {
  parseLockfile(lockfile); // validation + fail-closed errors
  const entries: RawEntry[] = [];
  if (!isRecord(lockfile)) return entries;
  const packages = lockfile["packages"];
  if (isRecord(packages)) {
    for (const [path, raw] of Object.entries(packages)) {
      if (path === "" || !isRecord(raw)) continue;
      const marker = "node_modules/";
      const idx = path.lastIndexOf(marker);
      if (idx === -1) continue;
      const name = path.slice(idx + marker.length);
      if (name.length === 0) continue;
      const deps = raw["dependencies"];
      entries.push(withOptionals({
        name,
        path,
        dependencyNames: isRecord(deps) ? Object.keys(deps) : [],
        hasInstallScript: raw["hasInstallScript"] === true,
        dev: raw["dev"] === true,
      }, raw));
    }
    return entries;
  }
  const dependencies = lockfile["dependencies"];
  if (isRecord(dependencies)) {
    const walk = (deps: Record<string, unknown>, prefix: string): void => {
      for (const [name, raw] of Object.entries(deps)) {
        if (!isRecord(raw)) continue;
        const path = prefix ? `${prefix}/node_modules/${name}` : `node_modules/${name}`;
        const nested = raw["dependencies"];
        const requires = raw["requires"];
        entries.push(withOptionals({
          name,
          path,
          dependencyNames: [
            ...(isRecord(nested) ? Object.keys(nested) : []),
            ...(isRecord(requires) ? Object.keys(requires) : []),
          ],
          hasInstallScript: raw["hasInstallScript"] === true,
          dev: raw["dev"] === true,
        }, raw));
        if (isRecord(nested)) walk(nested, path);
      }
    };
    walk(dependencies, "");
  }
  return entries;
}

/**
 * Resolve a dependency name from an entry's path the way Node does:
 * nearest enclosing node_modules first, then the top level.
 */
function resolveDependency(
  fromPath: string,
  depName: string,
  byPath: Map<string, RawEntry>,
): RawEntry | undefined {
  let dir = fromPath;
  for (;;) {
    const candidate = `${dir}/node_modules/${depName}`;
    const hit = byPath.get(candidate);
    if (hit) return hit;
    const cut = dir.lastIndexOf("/node_modules/");
    if (cut === -1) break;
    dir = dir.slice(0, cut);
  }
  return byPath.get(`node_modules/${depName}`);
}

/** Build a CycloneDX 1.5 SBOM (subset) from a project's manifests. Pure. */
export function buildSbom(input: SbomInput): CycloneDxBom {
  const now = input.now ?? new Date();
  const entries = rawEntries(input.lockfile);
  const byPath = new Map<string, RawEntry>();
  for (const entry of entries) if (!byPath.has(entry.path)) byPath.set(entry.path, entry);

  // One component per name@version; nested duplicates of the same
  // name@version collapse, different versions stay distinct.
  const componentByKey = new Map<string, CycloneDxComponent>();
  const refByPath = new Map<string, string>();
  for (const entry of entries) {
    const ref = npmPurl(entry.name, entry.version);
    refByPath.set(entry.path, ref);
    if (componentByKey.has(ref)) continue;
    const { group, name } = splitScopedName(entry.name);
    const component: CycloneDxComponent = {
      type: "library",
      "bom-ref": ref,
      name,
      purl: ref,
      scope: entry.dev ? "optional" : "required",
    };
    if (group) component.group = group;
    if (entry.version) component.version = entry.version;

    const omitted: string[] = [];
    const installed = input.installedPackages?.[entry.name];
    const expression =
      (isRecord(installed) ? declaredLicenseOf(installed) : undefined) ??
      asString(input.metadata?.[entry.name]?.license ?? undefined);
    if (expression) component.licenses = licenseChoices(expression);
    else omitted.push("licenses");

    const hash = entry.integrity ? integrityToHash(entry.integrity) : undefined;
    if (hash) component.hashes = [hash];
    else omitted.push("hashes");

    if (entry.resolved && entry.resolved.startsWith("https://")) {
      component.externalReferences = [{ type: "distribution", url: entry.resolved }];
    }
    if (!entry.version) omitted.push("version");
    if (omitted.length > 0) {
      component.properties = [
        { name: "npm-supply-chain-scan:omitted-fields", value: omitted.sort().join(",") },
      ];
    }
    componentByKey.set(ref, component);
  }
  const components = [...componentByKey.values()].sort((a, b) =>
    (a.purl ?? a.name).localeCompare(b.purl ?? b.name),
  );

  // Root component from package.json when it names the project.
  let root: CycloneDxComponent | undefined;
  let rootRef: string | undefined;
  if (isRecord(input.packageJson)) {
    const rootName = asString(input.packageJson["name"]);
    const rootVersion = asString(input.packageJson["version"]);
    if (rootName) {
      rootRef = npmPurl(rootName, rootVersion);
      const { group, name } = splitScopedName(rootName);
      root = { type: "application", "bom-ref": rootRef, name, purl: rootRef };
      if (group) root.group = group;
      if (rootVersion) root.version = rootVersion;
    }
  }

  const edges = new Map<string, Set<string>>();
  const addEdge = (from: string, to: string): void => {
    if (from === to) return;
    let set = edges.get(from);
    if (!set) edges.set(from, (set = new Set()));
    set.add(to);
  };
  for (const entry of entries) {
    const from = refByPath.get(entry.path);
    if (!from) continue;
    for (const depName of entry.dependencyNames) {
      const target = resolveDependency(entry.path, depName, byPath);
      const to = target ? refByPath.get(target.path) : undefined;
      if (to) addEdge(from, to);
    }
  }
  if (rootRef && input.packageJson !== undefined) {
    for (const depName of directDependencyNames(input.packageJson)) {
      const target = byPath.get(`node_modules/${depName}`);
      const to = target ? refByPath.get(target.path) : undefined;
      if (to) addEdge(rootRef, to);
    }
  }

  const dependencyRefs = new Set<string>([
    ...(rootRef ? [rootRef] : []),
    ...components.map((c) => c["bom-ref"]),
  ]);
  const dependencies: CycloneDxDependency[] = [...dependencyRefs]
    .sort()
    .map((ref) => ({ ref, dependsOn: [...(edges.get(ref) ?? [])].sort() }));

  const bom: CycloneDxBom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: [
        {
          vendor: "ToniAdreal",
          name: "npm-supply-chain-scan",
          version: input.toolVersion ?? "0.2.0",
        },
      ],
    },
    components,
    dependencies,
  };
  if (root) bom.metadata.component = root;
  return bom;
}

/** Deterministic JSON rendering (components/edges are pre-sorted). */
export function renderSbom(input: SbomInput): string {
  return JSON.stringify(buildSbom(input), null, 2);
}
