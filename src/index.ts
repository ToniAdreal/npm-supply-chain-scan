export {
  SEVERITY_RANK,
  directDependencyNames,
  editDistance,
  exitCodeFor,
  parseLockfile,
  renderHumanReport,
  renderJsonReport,
  scanProject,
  typosquatMatch,
  type Finding,
  type LockEntry,
  type RegistryMetadata,
  type RuleId,
  type ScanInput,
  type ScanOptions,
  type ScanReport,
  type Severity,
  type TyposquatMatch,
} from "./scan.js";
export { POPULAR_PACKAGES, POPULAR_SCOPED_PACKAGES } from "./popular.js";
export { parseArgs, runCli, fetchMetadata, readInstalledPackages, USAGE, type CliIo, type ParsedArgs } from "./cli.js";
