/**
 * Prebuilt-binary artifact detection.
 *
 * Source review stops at an opaque binary: a bundled `.node` addon, ELF,
 * PE, Mach-O, shared library, or WebAssembly module inside an npm tarball
 * executes with the installer's privileges but cannot be read the way
 * JavaScript can, and an install script that downloads a binary at
 * install time fetches code that was never in the tarball at all — the
 * lockfile integrity hash says nothing about it. This module judges
 * caller-supplied tarball inventories (the file list a caller recorded
 * from the published tarball, e.g. `npm pack --dry-run` output plus
 * magic bytes read from the archive) and install-script text:
 *
 * - `bundled-binary` (BUNDLED_BINARY, medium): a native executable,
 *   shared library, Node addon, or wasm module ships in the tarball,
 *   detected by extension or by declared magic bytes. Magic wins over
 *   extension: an ELF hiding behind a `.js` name is still a binary, and
 *   the disguise is named. `.bin` is deliberately not flagged — npm
 *   `bin` shims are usually JavaScript.
 * - `binary-without-source` (high): binaries ship but no native source
 *   (`.c`/`.cc`/`.cpp`/`.h`/`.hpp`/`.rs`/`.go`/`binding.gyp`) is in the
 *   inventory, so there is nothing in the tarball the binary could have
 *   been built from. A JS loader does not count as source for this rule.
 * - `binary-download` (BINARY_DOWNLOAD): an install-lifecycle script
 *   references an external download URL. Plain HTTP, or no checksum
 *   verification named in the script, gates high; an HTTPS download
 *   whose script names a checksum (`sha256`/`sha512`/`checksum`/
 *   `integrity`) gates medium — the bytes still arrive outside the
 *   lockfile's integrity guarantee.
 *
 * Downgrades are explicit and named, never silent:
 * - A caller-declared *verified* attestation (`attestation.verified:
 *   true`, e.g. a DSSE bundle this scanner's attestation module already
 *   checked) drops each binary finding one severity step and is quoted
 *   in the evidence. An attestation that is merely claimed
 *   (`verified` absent/false) downgrades nothing and says so.
 * - A per-file exemption (`exemptions: [{ package, path, justification,
 *   author, expiresAt }]`) suppresses that file's `bundled-binary`
 *   finding and emits an info `binary-exempted` finding naming the
 *   justification, author, and expiry, so the waiver is visible in
 *   every report format. An expired exemption suppresses nothing; the
 *   original finding returns and names the expired waiver.
 * - Combination order is pinned: exemptions are judged first (a valid
 *   one removes the file from the binary set, so it cannot trigger
 *   `binary-without-source` either), then the attestation downgrade
 *   applies to whatever findings remain. VEX statements judge advisory
 *   matches only and never suppress binary findings; a baseline
 *   acceptance may still accept them afterwards, by fingerprint.
 *
 * Honest boundary: inventories and magic bytes are caller-recorded
 * input. This module does not download tarballs, unpack archives, or
 * disassemble binaries; a caller who records a clean inventory for a
 * dirty tarball gets a clean report. Malformed inventories fail closed
 * with a named error instead of scanning ungated.
 */

export type BinaryRuleId =
  | "bundled-binary"
  | "binary-without-source"
  | "binary-download"
  | "binary-exempted";

export interface BinaryFinding {
  ruleId: BinaryRuleId;
  severity: "high" | "medium" | "low" | "info";
  packageName: string;
  version?: string;
  evidence: string;
  message: string;
}

export interface TarballFile {
  /** Tarball-relative path, e.g. "prebuilds/linux-x64/node.napi.node". */
  path: string;
  sizeBytes?: number;
  /** Leading bytes as lowercase hex, e.g. "7f454c46" for ELF. */
  magic?: string;
}

export interface BinaryExemption {
  packageName: string;
  /** Tarball-relative path the waiver covers; exact match only. */
  path: string;
  justification: string;
  author: string;
  /** ISO timestamp; at/after it the waiver no longer suppresses. */
  expiresAt: string;
}

export interface TarballInventory {
  packageName: string;
  version?: string;
  files: TarballFile[];
  /** Install-lifecycle script text by name (preinstall/install/postinstall). */
  scripts?: Record<string, string>;
  /**
   * Caller-declared attestation state. Only `verified: true` downgrades;
   * the caller asserts verification happened (see attestation.ts).
   */
  attestation?: { verified: boolean; predicateType?: string };
}

export interface TarballInventoriesFile {
  inventories: TarballInventory[];
  exemptions: BinaryExemption[];
}

const INSTALL_SCRIPT_NAMES = ["preinstall", "install", "postinstall"] as const;

const BINARY_EXTENSIONS: ReadonlyMap<string, string> = new Map([
  [".node", "Node native addon"],
  [".exe", "Windows executable"],
  [".dll", "Windows shared library"],
  [".so", "shared library"],
  [".dylib", "macOS shared library"],
  [".a", "static library"],
  [".lib", "static library"],
  [".wasm", "WebAssembly module"],
  [".com", "Windows executable"],
  [".msi", "Windows installer"],
  [".dmg", "macOS disk image"],
  [".pkg", "macOS installer package"],
  [".deb", "Debian package"],
  [".rpm", "RPM package"],
]);

const MAGIC_FORMATS: ReadonlyMap<string, string> = new Map([
  ["7f454c46", "ELF"],
  ["4d5a", "PE/COFF (MZ)"],
  ["feedface", "Mach-O 32-bit"],
  ["feedfacf", "Mach-O 64-bit"],
  ["cefaedfe", "Mach-O 32-bit (byte-swapped)"],
  ["cffaedfe", "Mach-O 64-bit (byte-swapped)"],
  ["cafebabe", "Mach-O fat / Java class (cafebabe)"],
  ["0061736d", "WebAssembly"],
]);

const NATIVE_SOURCE_EXTENSIONS = new Set([
  ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".rs", ".go", ".m", ".mm",
]);

const DOWNLOAD_TOOLS = [
  "curl", "wget", "certutil", "bitsadmin", "invoke-webrequest", "iwr",
  "node-pre-gyp", "prebuild-install", "prebuildify", "download",
] as const;

function fail(message: string): never {
  throw new TypeError(`npm-supply-chain-scan: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function reqString(value: unknown, what: string): string {
  if (typeof value !== "string" || value.length === 0) {
    fail(`${what} must be a non-empty string`);
  }
  return value;
}

function rejectUnknownKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  what: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) fail(`${what} has unknown key "${key}"`);
  }
}

function validateTarballPath(path: string, what: string): string {
  if (path.startsWith("/") || path.includes("\\") || path.includes("\0")) {
    fail(`${what} path ${JSON.stringify(path)} must be a tarball-relative POSIX path`);
  }
  const segments = path.split("/");
  if (segments.some((s) => s === "" || s === "." || s === "..")) {
    fail(`${what} path ${JSON.stringify(path)} must not contain empty, "." or ".." segments`);
  }
  return path;
}

function parseFile(raw: unknown, what: string): TarballFile {
  if (!isRecord(raw)) fail(`${what} must be an object`);
  rejectUnknownKeys(raw, ["path", "sizeBytes", "magic"], what);
  const file: TarballFile = { path: validateTarballPath(reqString(raw["path"], `${what}.path`), what) };
  if (raw["sizeBytes"] !== undefined) {
    const size = raw["sizeBytes"];
    if (typeof size !== "number" || !Number.isInteger(size) || size < 0) {
      fail(`${what}.sizeBytes must be a non-negative integer`);
    }
    file.sizeBytes = size;
  }
  if (raw["magic"] !== undefined) {
    const magic = reqString(raw["magic"], `${what}.magic`).toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]+$/.test(magic) || magic.length % 2 !== 0) {
      fail(`${what}.magic must be even-length hex bytes`);
    }
    file.magic = magic;
  }
  return file;
}

function parseInventory(raw: unknown, what: string, packageNameHint?: string): TarballInventory {
  if (!isRecord(raw)) fail(`${what} must be an object`);
  rejectUnknownKeys(raw, ["package", "packageName", "version", "files", "scripts", "attestation"], what);
  const declared = raw["packageName"] ?? raw["package"];
  if (declared !== undefined && packageNameHint !== undefined && declared !== packageNameHint) {
    fail(`${what} names package ${JSON.stringify(declared)} but is keyed under "${packageNameHint}"`);
  }
  const packageName = reqString(declared ?? packageNameHint, `${what}.package`);
  if (!Array.isArray(raw["files"])) fail(`${what}.files must be an array`);
  const files = (raw["files"] as unknown[]).map((f, i) => parseFile(f, `${what}.files[${i}]`));
  const seen = new Map<string, TarballFile>();
  for (const file of files) {
    const prior = seen.get(file.path);
    if (prior !== undefined) {
      if (prior.sizeBytes !== file.sizeBytes || prior.magic !== file.magic) {
        fail(`${what} lists "${file.path}" twice with conflicting size/magic`);
      }
      continue;
    }
    seen.set(file.path, file);
  }
  const inventory: TarballInventory = { packageName, files: [...seen.values()] };
  if (raw["version"] !== undefined) inventory.version = reqString(raw["version"], `${what}.version`);
  if (raw["scripts"] !== undefined) {
    if (!isRecord(raw["scripts"])) fail(`${what}.scripts must be an object`);
    const scripts: Record<string, string> = {};
    for (const [name, text] of Object.entries(raw["scripts"])) {
      scripts[name] = reqString(text, `${what}.scripts.${name}`);
    }
    inventory.scripts = scripts;
  }
  if (raw["attestation"] !== undefined) {
    const att = raw["attestation"];
    if (!isRecord(att)) fail(`${what}.attestation must be an object`);
    rejectUnknownKeys(att, ["verified", "predicateType"], `${what}.attestation`);
    if (typeof att["verified"] !== "boolean") {
      fail(`${what}.attestation.verified must be a boolean; an undeclared state downgrades nothing`);
    }
    inventory.attestation = {
      verified: att["verified"],
      ...(att["predicateType"] !== undefined
        ? { predicateType: reqString(att["predicateType"], `${what}.attestation.predicateType`) }
        : {}),
    };
  }
  return inventory;
}

function parseExemption(raw: unknown, what: string): BinaryExemption {
  if (!isRecord(raw)) fail(`${what} must be an object`);
  rejectUnknownKeys(raw, ["package", "packageName", "path", "justification", "author", "expiresAt"], what);
  const expiresAt = reqString(raw["expiresAt"], `${what}.expiresAt`);
  if (Number.isNaN(new Date(expiresAt).getTime())) {
    fail(`${what}.expiresAt ${JSON.stringify(expiresAt)} is not a valid timestamp`);
  }
  return {
    packageName: reqString(raw["packageName"] ?? raw["package"], `${what}.package`),
    path: validateTarballPath(reqString(raw["path"], `${what}.path`), what),
    justification: reqString(raw["justification"], `${what}.justification`),
    author: reqString(raw["author"], `${what}.author`),
    expiresAt,
  };
}

/**
 * Parse a tarball-inventories file. Accepted shapes:
 * `{ inventories: [...], exemptions?: [...] }`, a bare inventory array,
 * or a package-name → inventory map. Malformed input fails closed.
 */
export function parseTarballInventories(raw: unknown): TarballInventoriesFile {
  let inventoriesRaw: unknown;
  let exemptionsRaw: unknown = [];
  if (Array.isArray(raw)) {
    inventoriesRaw = raw;
  } else if (isRecord(raw) && ("inventories" in raw || "exemptions" in raw)) {
    rejectUnknownKeys(raw, ["inventories", "exemptions"], "tarball inventories file");
    inventoriesRaw = raw["inventories"];
    exemptionsRaw = raw["exemptions"] ?? [];
  } else if (isRecord(raw)) {
    const inventories = Object.entries(raw).map(([name, inv]) =>
      parseInventory(inv, `tarball inventory for "${name}"`, name),
    );
    return finishParse(inventories, []);
  } else {
    fail("tarball inventories must be an object or array");
  }
  if (!Array.isArray(inventoriesRaw)) fail("tarball inventories.inventories must be an array");
  if (!Array.isArray(exemptionsRaw)) fail("tarball inventories.exemptions must be an array");
  const inventories = (inventoriesRaw as unknown[]).map((inv, i) =>
    parseInventory(inv, `tarball inventories[${i}]`),
  );
  const exemptions = (exemptionsRaw as unknown[]).map((ex, i) =>
    parseExemption(ex, `tarball inventories.exemptions[${i}]`),
  );
  return finishParse(inventories, exemptions);
}

function finishParse(
  inventories: TarballInventory[],
  exemptions: BinaryExemption[],
): TarballInventoriesFile {
  const names = new Set<string>();
  for (const inventory of inventories) {
    if (names.has(inventory.packageName)) {
      fail(`duplicate tarball inventory for "${inventory.packageName}"`);
    }
    names.add(inventory.packageName);
  }
  for (const exemption of exemptions) {
    if (!names.has(exemption.packageName)) {
      fail(`binary exemption names "${exemption.packageName}", which has no tarball inventory`);
    }
    const inventory = inventories.find((i) => i.packageName === exemption.packageName);
    const exemptedFile = inventory?.files.find((f) => f.path === exemption.path);
    if (exemptedFile === undefined) {
      fail(
        `binary exemption for "${exemption.packageName}" names path "${exemption.path}", ` +
          "which is not in its inventory; a waiver for an absent file waives nothing",
      );
    }
    if (classifyTarballFile(exemptedFile) === null) {
      fail(
        `binary exemption for "${exemption.packageName}" names path "${exemption.path}", ` +
          "which does not classify as a binary; there is no finding to waive",
      );
    }
  }
  return { inventories, exemptions };
}

export interface BinaryClassification {
  /** Why the file counts as a prebuilt binary, quoted in evidence. */
  reason: string;
  /** True when magic bytes contradict a non-binary extension. */
  disguised: boolean;
}

/**
 * Classify one inventory file. Magic bytes win over the extension in
 * both directions of disagreement that matter: binary magic behind a
 * source-looking name is a disguised binary; a binary extension with no
 * (or unrecognized) magic still flags by extension, since the recorded
 * magic may simply be truncated.
 */
export function classifyTarballFile(file: TarballFile): BinaryClassification | null {
  const base = file.path.split("/").pop() ?? file.path;
  const lower = base.toLowerCase();
  let extensionKind: string | undefined;
  for (const [ext, kind] of BINARY_EXTENSIONS) {
    if (lower.endsWith(ext)) extensionKind = kind;
  }
  // Versioned shared libraries: libfoo.so.1, libfoo.so.1.2.3
  if (extensionKind === undefined && /\.so\.\d+(\.\d+)*$/.test(lower)) {
    extensionKind = "shared library (versioned)";
  }
  let magicKind: string | undefined;
  if (file.magic !== undefined) {
    for (const [magic, kind] of MAGIC_FORMATS) {
      if (file.magic.startsWith(magic)) {
        magicKind = kind;
        break;
      }
    }
  }
  if (magicKind !== undefined && extensionKind === undefined) {
    return {
      reason: `magic bytes ${file.magic} identify ${magicKind} behind a non-binary name`,
      disguised: true,
    };
  }
  if (extensionKind !== undefined) {
    return {
      reason: magicKind !== undefined
        ? `${extensionKind} by extension, magic bytes ${file.magic} confirm ${magicKind}`
        : `${extensionKind} by extension`,
      disguised: false,
    };
  }
  return null;
}

function isNativeSource(file: TarballFile): boolean {
  const base = (file.path.split("/").pop() ?? file.path).toLowerCase();
  if (base === "binding.gyp" || base === "binding.gypi") return true;
  const dot = base.lastIndexOf(".");
  return dot !== -1 && NATIVE_SOURCE_EXTENSIONS.has(base.slice(dot));
}

const SEVERITY_ORDER = ["info", "low", "medium", "high"] as const;

function downgrade(severity: BinaryFinding["severity"]): BinaryFinding["severity"] {
  const idx = SEVERITY_ORDER.indexOf(severity);
  return SEVERITY_ORDER[Math.max(0, idx - 1)] ?? severity;
}

export interface CheckBinariesOptions {
  /** Reference time for exemption expiry. Defaults to the current time. */
  now?: Date;
}

/**
 * Judge parsed inventories. Pure: no filesystem or network access.
 * Findings are returned in inventory order; the scanner sorts them.
 */
export function checkPrebuiltBinaries(
  parsed: TarballInventoriesFile,
  options: CheckBinariesOptions = {},
): BinaryFinding[] {
  const now = options.now ?? new Date();
  const findings: BinaryFinding[] = [];
  for (const inventory of parsed.inventories) {
    const where = inventory.version
      ? `${inventory.packageName}@${inventory.version}`
      : inventory.packageName;
    const push = (
      ruleId: BinaryRuleId,
      severity: BinaryFinding["severity"],
      evidence: string,
      message: string,
    ): void => {
      const finding: BinaryFinding = {
        ruleId, severity, packageName: inventory.packageName, evidence, message,
      };
      if (inventory.version !== undefined) finding.version = inventory.version;
      findings.push(finding);
    };
    const attested = inventory.attestation?.verified === true;
    const attestationNote = attested
      ? `; downgraded one step: caller-declared verified attestation` +
        (inventory.attestation?.predicateType
          ? ` (${inventory.attestation.predicateType})`
          : "")
      : inventory.attestation !== undefined
        ? "; attestation claimed but not verified, so no downgrade"
        : "";
    const applyAttestation = (
      severity: BinaryFinding["severity"],
    ): BinaryFinding["severity"] => (attested ? downgrade(severity) : severity);

    // Exemptions first: a valid waiver removes the file from the binary
    // set entirely (and is named at info); an expired one changes
    // nothing and is named on the returning finding.
    const exemptedPaths = new Set<string>();
    const expiredByPath = new Map<string, BinaryExemption>();
    for (const exemption of parsed.exemptions) {
      if (exemption.packageName !== inventory.packageName) continue;
      if (now.getTime() < new Date(exemption.expiresAt).getTime()) {
        exemptedPaths.add(exemption.path);
        push(
          "binary-exempted", "info",
          `BUNDLED_BINARY exempted for ${exemption.path}: ${exemption.justification} ` +
            `(waived by ${exemption.author}, expires ${exemption.expiresAt})`,
          `${where} ships ${exemption.path} under a named binary exemption; ` +
            "the waiver, not the binary, is what this finding records.",
        );
      } else {
        expiredByPath.set(exemption.path, exemption);
      }
    }

    const binaries: { file: TarballFile; classification: BinaryClassification }[] = [];
    for (const file of inventory.files) {
      if (exemptedPaths.has(file.path)) continue;
      const classification = classifyTarballFile(file);
      if (classification !== null) binaries.push({ file, classification });
    }

    for (const { file, classification } of binaries) {
      const expired = expiredByPath.get(file.path);
      const size = file.sizeBytes !== undefined ? `, ${file.sizeBytes} bytes` : "";
      push(
        "bundled-binary",
        applyAttestation(classification.disguised ? "high" : "medium"),
        `BUNDLED_BINARY ${file.path}${size}: ${classification.reason}` +
          (expired
            ? `; exemption by ${expired.author} expired ${expired.expiresAt} (EXEMPTION_EXPIRED), so the finding stands`
            : "") +
          attestationNote,
        classification.disguised
          ? `${where} ships a binary disguised as ${file.path}; source review cannot see what it does.`
          : `${where} ships the prebuilt binary ${file.path}; opaque binaries bypass source review entirely.`,
      );
    }

    if (binaries.length > 0 && !inventory.files.some(isNativeSource)) {
      push(
        "binary-without-source",
        applyAttestation("high"),
        `BUNDLED_BINARY without native source: ${binaries.map((b) => b.file.path).join(", ")}; ` +
          "no .c/.cc/.cpp/.h/.rs/.go or binding.gyp in the inventory" + attestationNote,
        `${where} ships prebuilt binaries with no corresponding native source in the tarball, ` +
          "so nothing in the package shows what the binaries were built from.",
      );
    }

    for (const name of INSTALL_SCRIPT_NAMES) {
      const script = inventory.scripts?.[name];
      if (script === undefined) continue;
      const urls = script.match(/https?:\/\/[^\s"'`)\]]+/g) ?? [];
      if (urls.length === 0) continue;
      const plainHttp = urls.some((u) => u.startsWith("http://"));
      const checksumNamed = /sha256|sha512|checksum|integrity/i.test(script);
      const tool = DOWNLOAD_TOOLS.find((t) =>
        new RegExp(`(^|[^a-z0-9-])${t.replace(/-/g, "\\-")}([^a-z0-9-]|$)`, "i").test(script),
      );
      // No attestation downgrade here: provenance covers the tarball,
      // not bytes fetched at install time.
      push(
        "binary-download",
        plainHttp || !checksumNamed ? "high" : "medium",
        `BINARY_DOWNLOAD in ${name} script: ${urls.join(", ")}` +
          (tool ? ` via ${tool}` : "") +
          (plainHttp
            ? "; plain HTTP, so the download can be modified in transit"
            : checksumNamed
              ? "; HTTPS with a checksum named in the script"
              : "; HTTPS but no checksum verification named in the script") +
          (attested
            ? "; verified attestation covers the tarball, not this download, so no downgrade"
            : ""),
        `${where} downloads code at install time in its ${name} script; ` +
          "those bytes were never in the tarball and are outside the lockfile integrity hash.",
      );
    }
  }
  return findings;
}
