/**
 * Dependency-path explanation and remediation.
 *
 * A package-level finding ("example-lib@1.0.0 is vulnerable") is not
 * actionable on its own when the package is transitive: the reader
 * still has to work out who pulled it in and which direct dependency
 * to upgrade. This module builds the dependency graph recorded in the
 * lockfile and, for every locked package copy, computes the shortest
 * introduction path from the project root, whether the copy is a
 * direct or transitive dependency, and a named remediation.
 *
 * Honest boundary: paths follow the dependency declarations recorded
 * in the lockfile (`dependencies` / `optionalDependencies` of each
 * lock entry, resolved to the nearest enclosing `node_modules` copy
 * the way Node resolves them). They are not a runtime module-loading
 * graph: `peerDependencies` do not introduce a package, so they are
 * not edges, and a package the lockfile records but no declaration
 * reaches is reported as an orphan instead of being given an
 * invented path.
 */

export interface PathStep {
  name: string;
  version?: string;
}

export interface DependencyPathExplanation {
  packageName: string;
  version?: string;
  /** Lockfile path of this copy; nested duplicates stay distinct. */
  lockPath: string;
  /** True when the root declares this package directly. */
  direct: boolean;
  /** True when no declared dependency chain reaches this copy. */
  orphan: boolean;
  /**
   * Shortest introduction path, root first and this package last.
   * Empty for orphans: no path is invented for them.
   */
  path: PathStep[];
  /** First step after the root: the direct dependency that brings this copy in. */
  directAncestor?: PathStep;
  /** Named remediation; see remediationFor for the fixed-version form. */
  remediation: string;
}

export interface DependencyGraphNode {
  /** Lockfile path ("" for the root); nested copies are distinct nodes. */
  lockPath: string;
  name: string;
  version?: string;
  /** Declared dependency names (`dependencies` + `optionalDependencies`). */
  dependencyNames: string[];
}

export interface DependencyGraph {
  rootName: string;
  /** Every locked package copy, keyed by lockfile path. */
  nodes: Map<string, DependencyGraphNode>;
  /** Resolved edges by lockfile path; the root is keyed by "". */
  edges: Map<string, string[]>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function declaredNames(raw: Record<string, unknown>, fields: readonly string[]): string[] {
  const names = new Set<string>();
  for (const field of fields) {
    const deps = raw[field];
    if (isRecord(deps)) {
      for (const name of Object.keys(deps)) names.add(name);
    }
  }
  return [...names].sort();
}

const ENTRY_FIELDS = ["dependencies", "optionalDependencies"] as const;
const ROOT_FIELDS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

function isTopLevelPath(path: string): boolean {
  return /^node_modules\/(@[^/]+\/)?[^/]+$/.test(path);
}

/**
 * Build the dependency graph from a parsed package-lock.json
 * (lockfileVersion 1, 2, or 3). `packageJson`, when supplied, unions
 * its declared dependencies into the root's direct set, because
 * package.json is the declaration of record for directness. Malformed
 * lockfiles fail closed, mirroring parseLockfile.
 */
export function buildDependencyGraph(lockfile: unknown, packageJson?: unknown): DependencyGraph {
  if (!isRecord(lockfile)) fail("package-lock.json must be a JSON object");
  const nodes = new Map<string, DependencyGraphNode>();
  const rootDeclared = new Set<string>();
  let rootName = asString(lockfile["name"]) ?? "<root>";

  const packages = lockfile["packages"];
  const dependencies = lockfile["dependencies"];
  if (isRecord(packages)) {
    for (const [path, raw] of Object.entries(packages)) {
      if (!isRecord(raw)) continue;
      if (path === "") {
        rootName = asString(raw["name"]) ?? rootName;
        for (const name of declaredNames(raw, ROOT_FIELDS)) rootDeclared.add(name);
        continue;
      }
      const marker = "node_modules/";
      const idx = path.lastIndexOf(marker);
      if (idx === -1) continue;
      const name = path.slice(idx + marker.length);
      if (name.length === 0 || nodes.has(path)) continue;
      const node: DependencyGraphNode = {
        lockPath: path,
        name,
        dependencyNames: declaredNames(raw, ENTRY_FIELDS),
      };
      const version = asString(raw["version"]);
      if (version) node.version = version;
      nodes.set(path, node);
    }
  } else if (isRecord(dependencies)) {
    const walk = (deps: Record<string, unknown>, prefix: string): void => {
      for (const [name, raw] of Object.entries(deps)) {
        if (!isRecord(raw)) continue;
        const path = prefix ? `${prefix}/node_modules/${name}` : `node_modules/${name}`;
        const nested = raw["dependencies"];
        const requires = raw["requires"];
        if (!nodes.has(path)) {
          const node: DependencyGraphNode = {
            lockPath: path,
            name,
            dependencyNames: [
              ...new Set([
                ...(isRecord(nested) ? Object.keys(nested) : []),
                ...(isRecord(requires) ? Object.keys(requires) : []),
              ]),
            ].sort(),
          };
          const version = asString(raw["version"]);
          if (version) node.version = version;
          nodes.set(path, node);
        }
        if (isRecord(nested)) walk(nested, path);
      }
    };
    walk(dependencies, "");
  } else {
    fail("package-lock.json has neither a `packages` map nor a `dependencies` tree");
  }

  if (packageJson !== undefined) {
    if (!isRecord(packageJson)) fail("package.json must be a JSON object");
    rootName = asString(packageJson["name"]) ?? rootName;
    for (const name of declaredNames(packageJson, ROOT_FIELDS)) rootDeclared.add(name);
  }
  if (rootDeclared.size === 0) {
    // No root declaration anywhere (e.g. a v1 lockfile scanned without
    // its package.json): top-level copies are the only direct set the
    // lockfile itself evidences.
    for (const node of nodes.values()) {
      if (isTopLevelPath(node.lockPath)) rootDeclared.add(node.name);
    }
  }

  // Resolve a declared name the way Node does: nearest enclosing
  // node_modules first, then the top level. Unresolved declarations
  // (declared but not locked) produce no edge; lockfile-drift reports
  // the direct case separately.
  const resolve = (fromPath: string, depName: string): string | undefined => {
    let dir = fromPath;
    for (;;) {
      const candidate = dir ? `${dir}/node_modules/${depName}` : `node_modules/${depName}`;
      if (nodes.has(candidate)) return candidate;
      const cut = dir.lastIndexOf("/node_modules/");
      if (cut === -1) break;
      dir = dir.slice(0, cut);
    }
    return nodes.has(`node_modules/${depName}`) ? `node_modules/${depName}` : undefined;
  };

  const edges = new Map<string, string[]>();
  const rootEdges = new Set<string>();
  for (const name of rootDeclared) {
    const target = resolve("", name);
    if (target !== undefined) rootEdges.add(target);
  }
  edges.set("", [...rootEdges].sort());
  for (const node of nodes.values()) {
    const targets = new Set<string>();
    for (const name of node.dependencyNames) {
      const target = resolve(node.lockPath, name);
      if (target !== undefined && target !== node.lockPath) targets.add(target);
    }
    edges.set(node.lockPath, [...targets].sort());
  }
  return { rootName, nodes, edges };
}

function stepOf(node: DependencyGraphNode): PathStep {
  const step: PathStep = { name: node.name };
  if (node.version) step.version = node.version;
  return step;
}

function stepLabel(step: PathStep): string {
  return step.version ? `${step.name}@${step.version}` : step.name;
}

/** Element-wise lexicographic comparison of two introduction paths. */
function comparePaths(a: readonly PathStep[], b: readonly PathStep[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const sa = a[i];
    const sb = b[i];
    if (sa === undefined) return -1;
    if (sb === undefined) return 1;
    const diff = stepLabel(sa).localeCompare(stepLabel(sb));
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Named remediation for one explained copy. With `fixedVersion` (from
 * an OSV advisory) a direct dependency is told its upgrade target; a
 * transitive copy names the direct ancestor to upgrade, without
 * claiming that upgrade is guaranteed to pull the fixed version.
 */
export function remediationFor(
  explanation: Pick<DependencyPathExplanation, "packageName" | "direct" | "orphan" | "directAncestor">,
  fixedVersion?: string,
): string {
  const name = explanation.packageName;
  if (explanation.orphan) {
    return `${name} is not reachable from the root dependency declarations (orphan lock entry); ` +
      `prune the lockfile (reinstall) or declare it directly — no upgrade target can be named from the graph`;
  }
  if (explanation.direct) {
    return fixedVersion
      ? `upgrade direct dependency ${name} to ${fixedVersion} or later`
      : `${name} is a direct dependency; upgrade or remove it in package.json`;
  }
  const ancestor = explanation.directAncestor;
  const ancestorLabel = ancestor ? stepLabel(ancestor) : "its direct ancestor";
  return fixedVersion
    ? `upgrade direct dependency ${ancestorLabel} to a release that pulls ${name} ${fixedVersion} or later, or pin ${name} with an override`
    : `${name} is transitive via direct dependency ${ancestorLabel}; upgrade ${ancestorLabel}, or pin ${name} with an override`;
}

/**
 * Explain every locked package copy: shortest introduction path from
 * the root (breadth-first; ties broken by the lexicographically
 * smallest path so results are deterministic), direct/transitive/
 * orphan classification, and a named remediation. Sorted by package
 * name, then version, then lockfile path.
 */
export function explainDependencyPaths(
  lockfile: unknown,
  packageJson?: unknown,
): DependencyPathExplanation[] {
  const graph = buildDependencyGraph(lockfile, packageJson);
  const rootStep: PathStep = { name: graph.rootName };

  // Level-by-level BFS. Every candidate at a level is gathered before
  // any of them is marked visited, so a copy reachable through two
  // parents at the same depth keeps the lexicographically smallest
  // shortest path, and cycles terminate via the visited set.
  const bestPath = new Map<string, PathStep[]>();
  let frontier: string[] = [""];
  const pathOf = new Map<string, PathStep[]>([["", [rootStep]]]);
  while (frontier.length > 0) {
    const candidates = new Map<string, PathStep[]>();
    for (const from of frontier) {
      const fromPath = pathOf.get(from) ?? [rootStep];
      for (const to of graph.edges.get(from) ?? []) {
        if (bestPath.has(to)) continue;
        const node = graph.nodes.get(to);
        if (!node) continue;
        const candidate = [...fromPath, stepOf(node)];
        const existing = candidates.get(to);
        if (existing === undefined || comparePaths(candidate, existing) < 0) {
          candidates.set(to, candidate);
        }
      }
    }
    frontier = [];
    for (const [lockPath, path] of candidates) {
      bestPath.set(lockPath, path);
      pathOf.set(lockPath, path);
      frontier.push(lockPath);
    }
  }

  const explanations: DependencyPathExplanation[] = [];
  for (const node of graph.nodes.values()) {
    const path = bestPath.get(node.lockPath);
    const explanation: DependencyPathExplanation = {
      packageName: node.name,
      lockPath: node.lockPath,
      direct: path !== undefined && path.length === 2,
      orphan: path === undefined,
      path: path ?? [],
      remediation: "",
    };
    if (node.version) explanation.version = node.version;
    const ancestor = path?.[1];
    if (ancestor) explanation.directAncestor = ancestor;
    explanation.remediation = remediationFor(explanation);
    explanations.push(explanation);
  }
  explanations.sort((a, b) =>
    a.packageName.localeCompare(b.packageName) ||
    (a.version ?? "").localeCompare(b.version ?? "") ||
    a.lockPath.localeCompare(b.lockPath),
  );
  return explanations;
}

/**
 * Pick the explanation a package-level finding should carry: exact
 * name (and version, when the finding has one), preferring a
 * reachable copy, then the shortest path, then the lexicographically
 * smallest path. Undefined when the package is not in the lockfile.
 */
export function explanationForPackage(
  explanations: readonly DependencyPathExplanation[],
  packageName: string,
  version?: string,
): DependencyPathExplanation | undefined {
  const matches = explanations.filter(
    (e) => e.packageName === packageName && (version === undefined || e.version === version),
  );
  matches.sort((a, b) =>
    Number(a.orphan) - Number(b.orphan) ||
    a.path.length - b.path.length ||
    comparePaths(a.path, b.path) ||
    a.lockPath.localeCompare(b.lockPath),
  );
  return matches[0];
}

/** One-line human rendering, e.g. "path: demo > a@1.0.0 > b@2.0.0 (transitive) — remediation: …". */
export function formatDependencyPath(explanation: DependencyPathExplanation): string {
  if (explanation.orphan) {
    return `path: orphan (not reachable from the root dependency declarations) — remediation: ${explanation.remediation}`;
  }
  const chain = explanation.path.map(stepLabel).join(" > ");
  const kind = explanation.direct ? "direct dependency" : "transitive";
  return `path: ${chain} (${kind}) — remediation: ${explanation.remediation}`;
}
