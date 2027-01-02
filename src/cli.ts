#!/usr/bin/env node
import { readFileSync, readdirSync, existsSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import { pathToFileURL } from "node:url";
import {
  exitCodeFor,
  parseLockfile,
  renderHumanReport,
  renderJsonReport,
  scanProject,
  type RegistryMetadata,
  type ScanInput,
  type Severity,
} from "./scan.js";
import { parseLicensePolicy } from "./policy.js";
import type { DependencyConfusionPolicy } from "./confusion.js";
import { parseAttestationsFile } from "./attestation.js";
import { renderSbom } from "./sbom.js";
import {
  buildBaseline,
  diffBaseline,
  fingerprintFinding,
  exitCodeForDiff,
  parseBaseline,
  renderBaselineHumanReport,
  renderBaselineJsonReport,
  summarizeBaselineUpdate,
} from "./baseline.js";
import { renderSarif } from "./sarif.js";
import { matchAdvisories, parseOsvAdvisories } from "./osv.js";
import { planUpgrades, renderUpgradePlan, upgradeFindingsFromMatches } from "./upgrade-plan.js";
import { parseEpssScores, parseKevCatalog, prioritizeFindings, renderPrioritization } from "./prioritize.js";
import {
  applyVexToQueue,
  draftVexStatements,
  evaluateVex,
  parseVexStatements,
  renderVexDocument,
  renderVexEvaluation,
  type VexEvaluation,
} from "./vex.js";
import {
  evaluateScorecards,
  exitCodeForScorecardGate,
  parseScorecardFile,
  renderScorecardGate,
} from "./scorecard.js";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  fetchImpl?: typeof fetch;
  now?: Date;
}

const SEVERITIES: readonly string[] = ["high", "medium", "low", "info"];

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

/** Read node_modules package.json files (top level and one scope deep). */
export function readInstalledPackages(dir: string): Record<string, unknown> {
  const root = join(dir, "node_modules");
  const out: Record<string, unknown> = {};
  if (!existsSync(root)) return out;
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith("@")) {
      const scopeDir = join(root, entry.name);
      for (const inner of readdirSync(scopeDir, { withFileTypes: true })) {
        if (!inner.isDirectory()) continue;
        const pkgPath = join(scopeDir, inner.name, "package.json");
        if (existsSync(pkgPath)) out[`${entry.name}/${inner.name}`] = readJson(pkgPath);
      }
    } else if (!entry.name.startsWith(".")) {
      const pkgPath = join(root, entry.name, "package.json");
      if (existsSync(pkgPath)) out[entry.name] = readJson(pkgPath);
    }
  }
  return out;
}

interface RegistryDoc {
  maintainers?: { name?: string }[];
  repository?: { url?: string } | string;
  time?: Record<string, string>;
  "dist-tags"?: { latest?: string };
  versions?: Record<string, {
    license?: string;
    _npmUser?: { name?: string };
    dist?: { attestations?: unknown };
  }>;
}

/** Fetch registry metadata for one package. Online mode only. */
export async function fetchMetadata(
  name: string,
  fetchImpl: typeof fetch,
): Promise<RegistryMetadata> {
  const res = await fetchImpl(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
  if (!res.ok) throw new Error(`registry lookup for ${name} failed: HTTP ${res.status}`);
  const doc = (await res.json()) as RegistryDoc;
  const meta: RegistryMetadata = {};
  if (Array.isArray(doc.maintainers)) {
    meta.maintainers = doc.maintainers.map((m) => m.name ?? "unknown");
  }
  if (typeof doc.repository === "string") meta.repository = doc.repository;
  else if (doc.repository?.url) meta.repository = doc.repository.url;
  else meta.repository = null;
  const created = doc.time?.["created"];
  if (created) meta.publishedAt = created;
  const latest = doc["dist-tags"]?.latest;
  const versionDoc = latest ? doc.versions?.[latest] : undefined;
  if (versionDoc) {
    meta.license = typeof versionDoc.license === "string" && versionDoc.license.length > 0
      ? versionDoc.license
      : null;
    // Presence of dist.attestations is the registry's provenance signal.
    // The attestation bundle itself is not fetched or verified here.
    meta.provenance = versionDoc.dist?.attestations
      ? {
          attested: true,
          ...(versionDoc._npmUser?.name ? { publisher: versionDoc._npmUser.name } : {}),
        }
      : null;
  }
  return meta;
}

export type ReportFormat = "human" | "json" | "sarif";

export interface ParsedArgs {
  dir: string;
  /** Report format; --json is shorthand for --format json. */
  format: ReportFormat;
  /** True when format is "json" (kept for existing callers). */
  json: boolean;
  online: boolean;
  failOn: Severity;
  policyPath?: string;
  requireProvenance: boolean;
  sbom: boolean;
  upgradePlan: boolean;
  advisoriesPath?: string;
  epssPath?: string;
  kevPath?: string;
  vexPath?: string;
  writeVexPath?: string;
  vexAuthor?: string;
  scorecardsPath?: string;
  tarballInventoriesPath?: string;
  attestationsPath?: string;
  baselinePath?: string;
  writeBaselinePath?: string;
  privateScopes: string[];
  privatePackages: string[];
  privateRegistries: string[];
  npmrcPath?: string;
}

export function parseArgs(argv: readonly string[]): ParsedArgs {
  let dir = ".";
  let format: ReportFormat = "human";
  let formatExplicit = false;
  let jsonExplicit = false;
  let online = false;
  let failOn: Severity = "high";
  let policyPath: string | undefined;
  let requireProvenance = false;
  let sbom = false;
  let upgradePlan = false;
  let advisoriesPath: string | undefined;
  let epssPath: string | undefined;
  let kevPath: string | undefined;
  let vexPath: string | undefined;
  let writeVexPath: string | undefined;
  let vexAuthor: string | undefined;
  let scorecardsPath: string | undefined;
  let tarballInventoriesPath: string | undefined;
  let attestationsPath: string | undefined;
  let baselinePath: string | undefined;
  let writeBaselinePath: string | undefined;
  const privateScopes: string[] = [];
  const privatePackages: string[] = [];
  const privateRegistries: string[] = [];
  let npmrcPath: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "--json") {
      if (formatExplicit && format !== "json") {
        throw new Error(`--json cannot be combined with --format ${format}`);
      }
      format = "json";
      jsonExplicit = true;
    } else if (arg === "--format" || arg.startsWith("--format=")) {
      const value = arg === "--format" ? (argv[++i] ?? "") : arg.slice("--format=".length);
      if (value !== "human" && value !== "json" && value !== "sarif") {
        throw new Error(`--format expects one of human/json/sarif, got "${value}"`);
      }
      if (jsonExplicit && value !== "json") {
        throw new Error(`--json cannot be combined with --format ${value}`);
      }
      if (formatExplicit && format !== value) {
        throw new Error(`--format given twice with different values (${format} and ${value})`);
      }
      format = value;
      formatExplicit = true;
    }
    else if (arg === "--online") online = true;
    else if (arg === "--require-provenance") requireProvenance = true;
    else if (arg === "--sbom") sbom = true;
    else if (arg === "--upgrade-plan") upgradePlan = true;
    else if (arg === "--policy") {
      const value = argv[++i] ?? "";
      if (value.length === 0) throw new Error("--policy expects a path to a JSON policy file");
      policyPath = value;
    } else if (arg.startsWith("--policy=")) {
      const value = arg.slice("--policy=".length);
      if (value.length === 0) throw new Error("--policy expects a path to a JSON policy file");
      policyPath = value;
    }
    else if (arg === "--advisories") {
      const value = argv[++i] ?? "";
      if (value.length === 0) throw new Error("--advisories expects a path to an OSV JSON file");
      advisoriesPath = value;
    } else if (arg.startsWith("--advisories=")) {
      const value = arg.slice("--advisories=".length);
      if (value.length === 0) throw new Error("--advisories expects a path to an OSV JSON file");
      advisoriesPath = value;
    }
    else if (arg === "--epss" || arg === "--kev" || arg.startsWith("--epss=") || arg.startsWith("--kev=")) {
      const eq = arg.indexOf("=");
      const flag = eq === -1 ? arg : arg.slice(0, eq);
      const value = eq === -1 ? (argv[++i] ?? "") : arg.slice(eq + 1);
      if (value.length === 0) throw new Error(`${flag} expects a path to a JSON file`);
      if (flag === "--epss") epssPath = value;
      else kevPath = value;
    }
    else if (
      arg === "--vex" || arg === "--write-vex" || arg === "--vex-author" ||
      arg.startsWith("--vex=") || arg.startsWith("--write-vex=") || arg.startsWith("--vex-author=")
    ) {
      const eq = arg.indexOf("=");
      const flag = eq === -1 ? arg : arg.slice(0, eq);
      const value = eq === -1 ? (argv[++i] ?? "") : arg.slice(eq + 1);
      if (value.length === 0) {
        throw new Error(flag === "--vex-author" ? "--vex-author expects an author name" : `${flag} expects a path to a VEX JSON file`);
      }
      if (flag === "--vex") vexPath = value;
      else if (flag === "--write-vex") writeVexPath = value;
      else vexAuthor = value;
    }
    else if (arg === "--tarball-inventories" || arg.startsWith("--tarball-inventories=")) {
      const value = arg === "--tarball-inventories" ? (argv[++i] ?? "") : arg.slice("--tarball-inventories=".length);
      if (value.length === 0) throw new Error("--tarball-inventories expects a path to a tarball inventories JSON file");
      tarballInventoriesPath = value;
    }
    else if (arg === "--attestations") {
      const value = argv[++i] ?? "";
      if (value.length === 0) throw new Error("--attestations expects a path to an attestations JSON file");
      attestationsPath = value;
    } else if (arg.startsWith("--attestations=")) {
      const value = arg.slice("--attestations=".length);
      if (value.length === 0) throw new Error("--attestations expects a path to an attestations JSON file");
      attestationsPath = value;
    }
    else if (arg === "--scorecards" || arg.startsWith("--scorecards=")) {
      const value = arg === "--scorecards" ? (argv[++i] ?? "") : arg.slice("--scorecards=".length);
      if (value.length === 0) throw new Error("--scorecards expects a path to a scorecards JSON file");
      scorecardsPath = value;
    }
    else if (arg === "--baseline" || arg === "--write-baseline") {
      const value = argv[++i] ?? "";
      if (value.length === 0) throw new Error(`${arg} expects a path to a baseline JSON file`);
      if (arg === "--baseline") baselinePath = value;
      else writeBaselinePath = value;
    } else if (arg.startsWith("--baseline=") || arg.startsWith("--write-baseline=")) {
      const eq = arg.indexOf("=");
      const value = arg.slice(eq + 1);
      if (value.length === 0) throw new Error(`${arg.slice(0, eq)} expects a path to a baseline JSON file`);
      if (arg.startsWith("--baseline=")) baselinePath = value;
      else writeBaselinePath = value;
    }
    else if (
      arg === "--private-scope" || arg === "--private-package" ||
      arg === "--private-registry" || arg === "--npmrc" ||
      arg.startsWith("--private-scope=") || arg.startsWith("--private-package=") ||
      arg.startsWith("--private-registry=") || arg.startsWith("--npmrc=")
    ) {
      const eq = arg.indexOf("=");
      const flag = eq === -1 ? arg : arg.slice(0, eq);
      const value = eq === -1 ? (argv[++i] ?? "") : arg.slice(eq + 1);
      if (value.length === 0) throw new Error(`${flag} expects a value`);
      if (flag === "--private-scope") privateScopes.push(value);
      else if (flag === "--private-package") privatePackages.push(value);
      else if (flag === "--private-registry") privateRegistries.push(value);
      else npmrcPath = value;
    }
    else if (arg === "--fail-on") {
      const value = argv[++i] ?? "";
      if (!SEVERITIES.includes(value)) {
        throw new Error(`--fail-on expects one of ${SEVERITIES.join("/")}, got "${value}"`);
      }
      failOn = value as Severity;
    } else if (arg.startsWith("--fail-on=")) {
      const value = arg.slice("--fail-on=".length);
      if (!SEVERITIES.includes(value)) {
        throw new Error(`--fail-on expects one of ${SEVERITIES.join("/")}, got "${value}"`);
      }
      failOn = value as Severity;
    } else if (arg.startsWith("--")) {
      throw new Error(`unknown flag: ${arg}`);
    } else {
      dir = arg;
    }
  }
  if (baselinePath !== undefined && writeBaselinePath !== undefined) {
    throw new Error("--baseline and --write-baseline cannot be combined; write first, then gate against it");
  }
  if (sbom && (baselinePath !== undefined || writeBaselinePath !== undefined)) {
    throw new Error("--sbom cannot be combined with --baseline/--write-baseline");
  }
  if (sbom && (privateScopes.length > 0 || privatePackages.length > 0)) {
    throw new Error("--sbom cannot be combined with --private-scope/--private-package; confusion findings do not gate SBOM export");
  }
  if (privateRegistries.length > 0 && privateScopes.length === 0 && privatePackages.length === 0) {
    throw new Error("--private-registry needs at least one --private-scope or --private-package to check");
  }
  if (sbom && tarballInventoriesPath !== undefined) {
    throw new Error("--sbom cannot be combined with --tarball-inventories; binary findings do not gate SBOM export");
  }
  if (sbom && attestationsPath !== undefined) {
    throw new Error("--sbom cannot be combined with --attestations; attestation findings do not gate SBOM export");
  }
  if (sbom && format === "sarif") {
    throw new Error("--sbom cannot be combined with --format sarif; choose one export");
  }
  if (upgradePlan && advisoriesPath === undefined) {
    throw new Error("--upgrade-plan needs --advisories: the plan is built from advisory fixed versions");
  }
  if (upgradePlan && format !== "human") {
    throw new Error("--upgrade-plan is a human-report section; it cannot be combined with --format json/sarif");
  }
  if (upgradePlan && sbom) {
    throw new Error("--upgrade-plan cannot be combined with --sbom; choose one export");
  }
  if (upgradePlan && writeBaselinePath !== undefined) {
    throw new Error("--upgrade-plan cannot be combined with --write-baseline; write the baseline first, then plan against it with --baseline");
  }
  if ((epssPath !== undefined || kevPath !== undefined) && advisoriesPath === undefined) {
    throw new Error("--epss/--kev need --advisories: the queue prioritizes advisory matches");
  }
  if ((epssPath !== undefined || kevPath !== undefined) && format !== "human") {
    throw new Error("--epss/--kev render a human-report queue section; they cannot be combined with --format json/sarif");
  }
  if ((epssPath !== undefined || kevPath !== undefined) && sbom) {
    throw new Error("--epss/--kev cannot be combined with --sbom; choose one export");
  }
  if ((epssPath !== undefined || kevPath !== undefined) && (baselinePath !== undefined || writeBaselinePath !== undefined)) {
    throw new Error("--epss/--kev cannot be combined with --baseline/--write-baseline; prioritize the full advisory queue");
  }
  if ((vexPath !== undefined || writeVexPath !== undefined) && advisoriesPath === undefined) {
    throw new Error("--vex/--write-vex need --advisories: statements judge advisory matches");
  }
  if (vexPath !== undefined && writeVexPath !== undefined) {
    throw new Error("--vex and --write-vex cannot be combined; write drafts first, then gate against them with --vex");
  }
  if (writeVexPath !== undefined && vexAuthor === undefined) {
    throw new Error("--write-vex needs --vex-author: drafted judgments carry a named author");
  }
  if ((vexPath !== undefined || writeVexPath !== undefined) && format !== "human") {
    throw new Error("--vex/--write-vex are human-report modes; they cannot be combined with --format json/sarif");
  }
  if ((vexPath !== undefined || writeVexPath !== undefined) && sbom) {
    throw new Error("--vex/--write-vex cannot be combined with --sbom; choose one export");
  }
  if ((vexPath !== undefined || writeVexPath !== undefined) && (baselinePath !== undefined || writeBaselinePath !== undefined)) {
    throw new Error("--vex/--write-vex cannot be combined with --baseline/--write-baseline in the CLI; compose them in the library (VEX first, baseline second)");
  }
  if (writeVexPath !== undefined && (epssPath !== undefined || kevPath !== undefined)) {
    throw new Error("--write-vex cannot be combined with --epss/--kev; draft first, then prioritize with --vex");
  }
  if (scorecardsPath !== undefined && format !== "human") {
    throw new Error("--scorecards is a human-report gate; it cannot be combined with --format json/sarif");
  }
  if (scorecardsPath !== undefined && sbom) {
    throw new Error("--scorecards cannot be combined with --sbom; choose one export");
  }
  if (scorecardsPath !== undefined && (baselinePath !== undefined || writeBaselinePath !== undefined)) {
    throw new Error("--scorecards cannot be combined with --baseline/--write-baseline in the CLI; compose them in the library");
  }
  if (writeBaselinePath !== undefined && format === "sarif") {
    throw new Error("--write-baseline cannot be combined with --format sarif; write the baseline first, then export SARIF against it with --baseline");
  }
  const parsed: ParsedArgs = {
    dir, format, json: format === "json", online, failOn, requireProvenance, sbom, upgradePlan,
    privateScopes, privatePackages, privateRegistries,
  };
  if (npmrcPath !== undefined) parsed.npmrcPath = npmrcPath;
  if (policyPath !== undefined) parsed.policyPath = policyPath;
  if (advisoriesPath !== undefined) parsed.advisoriesPath = advisoriesPath;
  if (epssPath !== undefined) parsed.epssPath = epssPath;
  if (kevPath !== undefined) parsed.kevPath = kevPath;
  if (vexPath !== undefined) parsed.vexPath = vexPath;
  if (writeVexPath !== undefined) parsed.writeVexPath = writeVexPath;
  if (vexAuthor !== undefined) parsed.vexAuthor = vexAuthor;
  if (scorecardsPath !== undefined) parsed.scorecardsPath = scorecardsPath;
  if (tarballInventoriesPath !== undefined) parsed.tarballInventoriesPath = tarballInventoriesPath;
  if (attestationsPath !== undefined) parsed.attestationsPath = attestationsPath;
  if (baselinePath !== undefined) parsed.baselinePath = baselinePath;
  if (writeBaselinePath !== undefined) parsed.writeBaselinePath = writeBaselinePath;
  return parsed;
}

export const USAGE =
  "usage: npm-supply-chain-scan [dir] [--json] [--format human|json|sarif] [--online] [--fail-on high|medium|low|info] [--policy policy.json] [--require-provenance] [--sbom] [--upgrade-plan] [--baseline baseline.json] [--write-baseline baseline.json]  [--advisories osv.json] [--epss epss.json] [--kev kev.json] [--vex vex.json] [--write-vex vex.json --vex-author name] [--scorecards scorecards.json] [--tarball-inventories inventories.json] [--attestations attestations.json] [--private-scope @scope]... [--private-package name]... [--private-registry url]... [--npmrc path]";

/**
 * Repository-relative lockfile URI for SARIF locations: the scanned
 * directory relative to the working directory when that stays inside
 * the tree, else plain "package-lock.json" (an absolute or escaping
 * path would not map onto the repository in code scanning).
 */
function sarifLockfileUri(dir: string): string {
  const rel = isAbsolute(dir) ? relative(process.cwd(), dir) : dir;
  const clean = rel.split("\\").join("/").replace(/^\.\//, "").replace(/\/$/, "");
  if (clean === "" || clean === "." || clean.startsWith("../") || clean === "..") {
    return "package-lock.json";
  }
  return `${clean}/package-lock.json`;
}


/**
 * Render the minimal upgrade plan section for --upgrade-plan. Matches
 * are recomputed from the same lockfile + advisories the scan used;
 * with a baseline diff, only new findings are planned (fingerprints
 * come from the report's known-vulnerability findings).
 */
function upgradePlanSection(
  input: ScanInput,
  report: ReturnType<typeof scanProject>,
  newFingerprints?: ReadonlySet<string>,
): string {
  const entries = parseLockfile(input.lockfile);
  const unique = [...new Map(entries.map((e) => [`${e.name}@${e.version ?? ""}`, e])).values()];
  const matches = matchAdvisories(unique, parseOsvAdvisories(input.advisories));
  const findings = upgradeFindingsFromMatches(matches);
  if (newFingerprints !== undefined) {
    for (const finding of findings) {
      const reportFinding = report.findings.find(
        (f) =>
          f.ruleId === "known-vulnerability" &&
          f.packageName === finding.packageName &&
          f.version === finding.version &&
          finding.advisoryId !== undefined &&
          f.evidence.startsWith(finding.advisoryId),
      );
      if (reportFinding !== undefined) finding.fingerprint = fingerprintFinding(reportFinding);
    }
  }
  const plan = planUpgrades(
    {
      lockfile: input.lockfile,
      ...(input.packageJson !== undefined ? { packageJson: input.packageJson } : {}),
      findings,
    },
    newFingerprints !== undefined ? { onlyNew: true, newFingerprints } : {},
  );
  return renderUpgradePlan(plan);
}

/**
 * Run the CLI. Returns the process exit code instead of calling
 * process.exit, so tests can drive it in-process.
 * Exit codes: 0 = no finding at/above --fail-on, 1 = findings, 2 = usage/IO error.
 */
export async function runCli(argv: readonly string[], io: CliIo): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (err) {
    io.stderr(`${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`);
    return 2;
  }
  const lockPath = join(args.dir, "package-lock.json");
  const pkgPath = join(args.dir, "package.json");
  if (!existsSync(lockPath)) {
    io.stderr(`no package-lock.json in ${args.dir}\n`);
    return 2;
  }
  try {
    const input: ScanInput = {
      lockfile: readJson(lockPath),
      installedPackages: readInstalledPackages(args.dir),
      options: io.now ? { now: io.now } : {},
    };
    if (existsSync(pkgPath)) input.packageJson = readJson(pkgPath);
    if (args.policyPath !== undefined) {
      // Malformed policy files fail closed (exit 2), never scan ungated.
      input.options = { ...input.options, licensePolicy: parseLicensePolicy(readJson(args.policyPath)) };
    }
    if (args.advisoriesPath !== undefined) {
      // Malformed advisory files fail closed in scanProject (exit 2).
      input.advisories = readJson(args.advisoriesPath);
    }
    // Malformed EPSS/KEV files fail closed (exit 2 via catch) before any
    // report is printed, never silently prioritized without enrichment.
    const epssScores = args.epssPath !== undefined ? parseEpssScores(readJson(args.epssPath)) : undefined;
    const kevEntries = args.kevPath !== undefined ? parseKevCatalog(readJson(args.kevPath)) : undefined;
    // Malformed VEX fails closed (exit 2 via catch) before any report
    // prints: a broken suppression file never reads as "all suppressed".
    const vexStatements = args.vexPath !== undefined ? parseVexStatements(readJson(args.vexPath)) : undefined;
    // Malformed scorecards fail closed (exit 2 via catch) before any
    // report prints: a broken posture file never reads as "all pass".
    const scorecardFile =
      args.scorecardsPath !== undefined ? parseScorecardFile(readJson(args.scorecardsPath)) : undefined;
    if (args.tarballInventoriesPath !== undefined) {
      // Malformed inventories fail closed in scanProject (exit 2).
      input.tarballInventories = readJson(args.tarballInventoriesPath);
    }
    if (args.attestationsPath !== undefined) {
      // Malformed attestation files fail closed (exit 2 via catch).
      input.attestations = parseAttestationsFile(readJson(args.attestationsPath));
    }
    if (args.privateScopes.length > 0 || args.privatePackages.length > 0) {
      // Dependency-confusion gate. The project's own .npmrc is read for
      // scope pinning unless --npmrc points elsewhere; only registry
      // lines are parsed, auth tokens never enter findings. A malformed
      // policy or .npmrc fails closed (exit 2 via catch).
      const policy: DependencyConfusionPolicy = {
        privateScopes: args.privateScopes,
        privatePackages: args.privatePackages,
        ...(args.privateRegistries.length > 0
          ? { privateRegistries: args.privateRegistries }
          : {}),
      };
      input.options = { ...input.options, dependencyConfusion: policy };
      const npmrcPath = args.npmrcPath ?? join(args.dir, ".npmrc");
      if (existsSync(npmrcPath)) input.npmrc = readFileSync(npmrcPath, "utf8");
      else if (args.npmrcPath !== undefined) {
        throw new Error(`no .npmrc at ${args.npmrcPath}`);
      }
    }
    if (args.requireProvenance) {
      input.options = { ...input.options, requireProvenance: true };
    }
    if (args.online) {
      const fetchImpl = io.fetchImpl ?? fetch;
      const metadata: Record<string, RegistryMetadata> = {};
      const lock = input.lockfile as { packages?: Record<string, unknown> };
      const names = new Set<string>();
      for (const path of Object.keys(lock.packages ?? {})) {
        const idx = path.lastIndexOf("node_modules/");
        if (idx !== -1) names.add(path.slice(idx + "node_modules/".length));
      }
      for (const name of names) {
        metadata[name] = await fetchMetadata(name, fetchImpl);
      }
      input.metadata = metadata;
    }
    if (args.sbom) {
      // Export mode: the SBOM is the product, findings do not gate it.
      io.stdout(`${renderSbom({
        lockfile: input.lockfile,
        ...(input.packageJson !== undefined ? { packageJson: input.packageJson } : {}),
        ...(input.installedPackages ? { installedPackages: input.installedPackages } : {}),
        ...(input.metadata ? { metadata: input.metadata } : {}),
        ...(io.now ? { now: io.now } : {}),
      })}\n`);
      return 0;
    }
    const report = scanProject(input);
    const advisoryMatches = () => {
      const entries = parseLockfile(input.lockfile);
      const unique = [...new Map(entries.map((e) => [`${e.name}@${e.version ?? ""}`, e])).values()];
      return matchAdvisories(unique, parseOsvAdvisories(input.advisories));
    };
    if (args.writeVexPath !== undefined) {
      // Draft under_investigation statements for uncovered matches and
      // merge into any existing VEX file (parsed first, fail closed);
      // analyst judgments already recorded are preserved verbatim.
      const existing = existsSync(args.writeVexPath)
        ? parseVexStatements(readJson(args.writeVexPath))
        : [];
      const matches = advisoryMatches();
      const coveredKeys = new Set(
        evaluateVex(matches, existing, io.now ? { now: io.now } : {})
          .dispositions.filter((d) => d.status !== undefined || d.alerts.length > 0)
          .map((d) => `${d.advisoryId}\0${d.packageName}@${d.version}`),
      );
      const drafts = draftVexStatements(
        matches.filter((m) => !coveredKeys.has(`${m.advisoryId}\0${m.packageName}@${m.version}`)),
        { author: args.vexAuthor as string, ...(io.now ? { now: io.now } : {}) },
      );
      const all = [...existing, ...drafts];
      writeFileSync(
        args.writeVexPath,
        `${renderVexDocument(all, { author: args.vexAuthor as string, ...(io.now ? { now: io.now } : {}) })}\n`,
        "utf8",
      );
      io.stdout(
        `VEX written to ${args.writeVexPath}: ${all.length} statement(s) ` +
          `(${existing.length} preserved, ${drafts.length} new under_investigation draft(s))\n`,
      );
      return 0;
    }
    if (args.writeBaselinePath !== undefined) {
      // Accept current findings as the baseline. An existing baseline is
      // parsed first (malformed = fail closed, never overwritten blind)
      // and the update lists exactly which fingerprints move.
      const previous = existsSync(args.writeBaselinePath)
        ? parseBaseline(readJson(args.writeBaselinePath))
        : null;
      const next = buildBaseline(report, io.now ? { now: io.now } : {});
      const summary = summarizeBaselineUpdate(previous, next);
      writeFileSync(args.writeBaselinePath, `${JSON.stringify(next, null, 2)}\n`, "utf8");
      const lines = [
        `baseline written to ${args.writeBaselinePath}: ${next.fingerprints.length} finding fingerprint(s) accepted`,
        `added: ${summary.added.length}`,
        ...summary.added.map((fp) => `  + ${fp}`),
        `removed: ${summary.removed.length}`,
        ...summary.removed.map((fp) => `  - ${fp}`),
      ];
      io.stdout(`${lines.join("\n")}\n`);
      return 0;
    }
    if (args.baselinePath !== undefined) {
      // Malformed or missing baseline fails closed (exit 2 via catch):
      // gating against a broken baseline would wave new risks through.
      const baseline = parseBaseline(readJson(args.baselinePath));
      const diff = diffBaseline(report, baseline);
      const baselineText =
        args.format === "sarif"
          ? renderSarif(report, {
              lockfileUri: sarifLockfileUri(args.dir),
              baselineFingerprints: baseline.fingerprints,
            })
          : args.json
            ? renderBaselineJsonReport(report, diff)
            : renderBaselineHumanReport(report, diff);
      io.stdout(
        `${baselineText}\n` +
          (args.upgradePlan
            ? `${upgradePlanSection(
                input,
                report,
                new Set(diff.newFindings.map((f) => fingerprintFinding(f))),
              )}\n`
            : ""),
      );
      return exitCodeForDiff(diff, args.failOn);
    }
    const reportText =
      args.format === "sarif"
        ? renderSarif(report, { lockfileUri: sarifLockfileUri(args.dir) })
        : args.json
          ? renderJsonReport(report)
          : renderHumanReport(report);
    let vexEvaluation: VexEvaluation | undefined;
    let vexSection = "";
    if (vexStatements !== undefined) {
      vexEvaluation = evaluateVex(advisoryMatches(), vexStatements, {
        ...(kevEntries !== undefined ? { kev: kevEntries } : {}),
        ...(io.now ? { now: io.now } : {}),
      });
      vexSection = `${renderVexEvaluation(vexEvaluation)}\n`;
    }
    let queueSection = "";
    if (epssScores !== undefined || kevEntries !== undefined) {
      const prioritized = prioritizeFindings(advisoryMatches(), {
        ...(epssScores !== undefined ? { epss: epssScores } : {}),
        ...(kevEntries !== undefined ? { kev: kevEntries } : {}),
        ...(io.now ? { now: io.now } : {}),
      });
      queueSection = `${renderPrioritization(
        vexEvaluation !== undefined
          ? applyVexToQueue(prioritized, vexEvaluation, io.now ? { now: io.now } : {})
          : prioritized,
      )}\n`;
    }
    let scorecardExit = 0;
    let scorecardSection = "";
    if (scorecardFile !== undefined) {
      const entries = parseLockfile(input.lockfile);
      const unique = [...new Map(entries.map((e) => [e.name, e])).values()];
      const gate = evaluateScorecards(
        unique.map((e) => {
          const installed = input.installedPackages?.[e.name] as
            | { repository?: { url?: string } | string }
            | undefined;
          const repository =
            typeof installed?.repository === "string"
              ? installed.repository
              : installed?.repository?.url;
          return {
            name: e.name,
            ...(e.version !== undefined ? { version: e.version } : {}),
            ...(repository !== undefined ? { repository } : {}),
          };
        }),
        scorecardFile.entries,
        scorecardFile.policy,
        io.now ? { now: io.now } : {},
      );
      scorecardSection = `${renderScorecardGate(gate)}\n`;
      scorecardExit = exitCodeForScorecardGate(gate);
    }
    io.stdout(
      `${reportText}\n` +
        vexSection +
        queueSection +
        scorecardSection +
        (args.upgradePlan ? `${upgradePlanSection(input, report)}\n` : ""),
    );
    if (vexEvaluation !== undefined) {
      // Valid not_affected judgments turn the gate off for exactly those
      // known-vulnerability findings; every other finding gates as before.
      const suppressed = vexEvaluation.dispositions.filter(
        (d) => !d.gating && d.suppressedBy.includes("vex"),
      );
      const gatedReport = {
        ...report,
        findings: report.findings.filter(
          (f) =>
            !suppressed.some(
              (d) =>
                f.ruleId === "known-vulnerability" &&
                f.packageName === d.packageName &&
                f.version === d.version &&
                f.evidence.startsWith(d.advisoryId),
            ),
        ),
      };
      return Math.max(exitCodeFor(gatedReport, args.failOn), scorecardExit);
    }
    return Math.max(exitCodeFor(report, args.failOn), scorecardExit);
  } catch (err) {
    io.stderr(`${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
}

const invokedAsScript =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (invokedAsScript) {
  const code = await runCli(process.argv.slice(2), {
    stdout: (t) => process.stdout.write(t),
    stderr: (t) => process.stderr.write(t),
  });
  process.exit(code);
}
