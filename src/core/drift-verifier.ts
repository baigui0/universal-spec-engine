import { execFile } from "node:child_process";
import { lstatSync, realpathSync } from "node:fs";
import path from "node:path";
import { stripUrlCredentials } from "../adapters/contract-spec.js";
import { escapeMarkdownTableCell, sanitizeMarkdownText } from "./blueprint.js";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  DriftReportContractSchema,
  MAX_DRIFT_FINDINGS,
  isBlueprintContractV1,
  isTaskGraphContractV1,
  type BlueprintContract,
  type BlueprintStackEntry,
  type DriftDetectionMode,
  type DriftFinding,
  type DriftFindingCode,
  type DriftReportContract,
  type DriftSeverity,
  type DriftSummary,
  type DriftVerdict,
  type MicroTask,
  type ProjectState
} from "./contracts.js";
import { sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";
import { runStaticCraftAndSecurityGate } from "./static-craft-security-gate.js";
import { TaskGraphError, normalizeRepoRelativePath } from "./task-graph.js";
import {
  WorkspaceError,
  inspectWorkspace,
  isWithinRoot,
  readBoundedTextFile,
  validateWorkspaceRootInput,
  type WorkspaceFsHooks
} from "./workspace.js";

export const MAX_CHANGED_FILES = 500;
export const MAX_HYGIENE_FILES = 50;
const GIT_TIMEOUT_MS = 5000;
const GIT_MAX_BUFFER_BYTES = 1024 * 1024;

export type DriftVerifierErrorCode =
  | "INVALID_BUILD_STATE"
  | "UNKNOWN_TASK_ID"
  | "INVALID_CHANGED_FILE"
  | "WORKSPACE_VERIFICATION_ERROR";

export class DriftVerifierError extends Error {
  public readonly code: DriftVerifierErrorCode;

  public constructor(code: DriftVerifierErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "DriftVerifierError";
    this.code = code;
  }
}

export type GitStatusRunner = (
  canonicalRoot: string
) => Promise<{ readonly ok: boolean; readonly stdout: string }>;

export interface VerifyBuildConformanceInput {
  readonly project: ProjectState;
  readonly workspaceRoot: string;
  readonly taskId?: string | undefined;
  readonly changedFiles?: readonly string[] | undefined;
  readonly checkStaticHygiene?: boolean | undefined;
  readonly gitRunner?: GitStatusRunner | undefined;
  readonly fsHooks?: WorkspaceFsHooks | undefined;
  readonly now?: Date | undefined;
}

export interface ExtractedManifestDependency {
  readonly name: string;
  readonly versionSpec: string;
}

const SEVERITY_RANK: Readonly<Record<DriftSeverity, number>> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4
};

const PROTOTYPE_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const SUPPORTED_ROOT_MANIFESTS = [
  "package.json",
  "Cargo.toml",
  "pyproject.toml",
  "requirements.txt",
  "go.mod",
  "build.gradle",
  "build.gradle.kts",
  "fabric.mod.json",
  "blender_manifest.toml",
  "platformio.ini"
] as const;

const SUPPORTED_MANIFEST_BASENAMES = new Set<string>(SUPPORTED_ROOT_MANIFESTS);

const CODE_FILE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".py",
  ".rs",
  ".go",
  ".java",
  ".kt",
  ".cs",
  ".cpp",
  ".c",
  ".h",
  ".hpp",
  ".lua",
  ".gd",
  ".swift"
]);

const DIRECTIVE_MARKERS: readonly { readonly label: string; readonly regex: RegExp }[] = [
  {
    label: `@ts-${"ignore"}`,
    regex: new RegExp(`@ts-${"ignore"}\\b`)
  },
  {
    label: `@ts-${"expect-error"}`,
    regex: new RegExp(`@ts-${"expect-error"}\\b`)
  },
  {
    label: `@ts-${"nocheck"}`,
    regex: new RegExp(`@ts-${"nocheck"}\\b`)
  },
  {
    label: `eslint-${"disable"}`,
    regex: new RegExp(`\\beslint-${"disable"}\\b`)
  }
];

const COMMENT_SHORTCUT_WORD_CHECKS: readonly { readonly label: string; readonly regex: RegExp }[] =
  [
    {
      label: `${"TO"}${"DO"}`,
      regex: new RegExp(`\\b${"TO"}${"DO"}\\b`)
    },
    {
      label: `${"FIX"}${"ME"}`,
      regex: new RegExp(`\\b${"FIX"}${"ME"}\\b`)
    },
    {
      label: `${"HA"}${"CK"}`,
      regex: new RegExp(`\\b${"HA"}${"CK"}\\b`)
    }
  ];

const PRIVATE_KEY_HEADER_RE = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;
const GITHUB_PAT_RE = /\bghp_[A-Za-z0-9]{20,}\b/;
const SECRET_API_KEY_RE = /\bsk-[A-Za-z0-9_-]{20,}\b/;
const URL_CREDENTIALS_RE =
  /\b([a-zA-Z][a-zA-Z0-9+.-]{1,15}):\/\/([^/\s:@"'`<>]+):([^/\s@"'`<>]+)@([A-Za-z0-9.-]+)/g;

const PLACEHOLDER_CRED_VALUES = new Set([
  "user",
  "username",
  "pass",
  "password",
  "secret",
  "token",
  "changeme",
  "placeholder",
  "example",
  "xxx",
  "***"
]);

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function getFsErrorCode(err: unknown): string {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { readonly code?: unknown }).code;
    return typeof code === "string" ? code : "";
  }
  return "";
}

function hasGitEntry(canonicalRoot: string): boolean {
  const gitPath = path.join(canonicalRoot, ".git");
  try {
    const stats = lstatSync(gitPath);
    if (!stats.isDirectory()) {
      return false;
    }
    const resolvedGitPath = realpathSync.native(gitPath);
    return isWithinRoot(canonicalRoot, resolvedGitPath);
  } catch (err: unknown) {
    const code = getFsErrorCode(err);
    if (code !== "ENOENT") {
      process.stderr.write(
        `[drift-verifier] Unable to stat git directory: ${stripFilesystemPaths(String(err))}\n`
      );
    }
    return false;
  }
}

function buildHardenedGitEnv(canonicalRoot: string): Record<string, string> {
  const env: Record<string, string> = {
    GIT_OPTIONAL_LOCKS: "0",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_PAGER: "cat",
    LC_ALL: "C"
  };

  const parentDir = path.dirname(canonicalRoot);
  if (parentDir !== canonicalRoot) {
    env["GIT_CEILING_DIRECTORIES"] = parentDir;
  }

  for (const key of ["PATH", "SYSTEMROOT", "COMSPEC", "HOME", "USERPROFILE"] as const) {
    const value = process.env[key];
    if (value !== undefined && value.length > 0) {
      env[key] = value;
    }
  }

  return env;
}

function runHardenedGitStatus(
  canonicalRoot: string
): Promise<{ readonly ok: boolean; readonly stdout: string }> {
  const args = [
    "--no-pager",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=",
    "-c",
    "core.quotePath=false",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-C",
    canonicalRoot,
    "--git-dir",
    path.join(canonicalRoot, ".git"),
    "--work-tree",
    canonicalRoot,
    "status",
    "--porcelain=v1",
    "-z",
    "--untracked-files=all",
    "--ignore-submodules=all"
  ];

  return new Promise((resolve) => {
    try {
      const child = execFile(
        "git",
        args,
        {
          shell: false,
          windowsHide: true,
          timeout: GIT_TIMEOUT_MS,
          maxBuffer: GIT_MAX_BUFFER_BYTES,
          encoding: "utf8",
          env: buildHardenedGitEnv(canonicalRoot)
        },
        (err, stdout) => {
          if (err !== null) {
            process.stderr.write(
              `[drift-verifier] Git status unavailable: ${stripFilesystemPaths(err.message)}\n`
            );
            resolve({ ok: false, stdout: "" });
            return;
          }
          resolve({ ok: true, stdout: typeof stdout === "string" ? stdout : "" });
        }
      );
      child.stdin?.end();
    } catch (err: unknown) {
      process.stderr.write(
        `[drift-verifier] Failed to spawn git status: ${stripFilesystemPaths(String(err))}\n`
      );
      resolve({ ok: false, stdout: "" });
    }
  });
}

const MAX_OVERFLOW_PATHS = 50;

/**
 * Parses `git status --porcelain=v1 -z` output, handling rename/copy double-token
 * entries (`XY TO_PATH\0FROM_PATH\0`), surfacing rejected paths, scanning truncated
 * overflow entries for sensitive configs, and capping primary paths at 500 entries.
 */
export function parseGitPorcelainZ(rawStdout: string): {
  paths: string[];
  rejectedPaths: string[];
  overflowSensitivePaths: string[];
  truncated: boolean;
} {
  if (rawStdout.length === 0) {
    return { paths: [], rejectedPaths: [], overflowSensitivePaths: [], truncated: false };
  }

  const tokens = rawStdout.split("\0");
  const seen = new Set<string>();
  const rejectedSeen = new Set<string>();
  const overflowSeen = new Set<string>();
  const paths: string[] = [];
  const rejectedPaths: string[] = [];
  const overflowSensitivePaths: string[] = [];
  let truncated = false;

  const tryAddPath = (candidate: string): void => {
    if (candidate.length === 0) {
      return;
    }
    let normalized: string;
    try {
      normalized = normalizeRepoRelativePath(candidate);
    } catch (err: unknown) {
      if (err instanceof TaskGraphError) {
        const stripped = candidate.replace(/[\\/]+$/, "").replaceAll("\\", "/");
        const cleanRejected = sanitizeExternalText(
          stripped.length > 0 ? stripped : candidate,
          240
        );
        if (
          cleanRejected.length > 0 &&
          !rejectedSeen.has(cleanRejected) &&
          rejectedPaths.length < MAX_OVERFLOW_PATHS
        ) {
          rejectedSeen.add(cleanRejected);
          rejectedPaths.push(cleanRejected);
        }
        return;
      }
      throw err;
    }
    if (seen.has(normalized)) {
      return;
    }
    if (paths.length >= MAX_CHANGED_FILES) {
      truncated = true;
      const lower = normalized.normalize("NFC").toLowerCase();
      if (
        isSensitiveConfigPath(lower) &&
        !overflowSeen.has(normalized) &&
        overflowSensitivePaths.length < MAX_OVERFLOW_PATHS
      ) {
        overflowSeen.add(normalized);
        overflowSensitivePaths.push(normalized);
      }
      return;
    }
    seen.add(normalized);
    paths.push(normalized);
  };

  let idx = 0;
  while (idx < tokens.length) {
    const token = tokens[idx];
    if (token === undefined || token.length < 4 || token[2] !== " ") {
      idx += 1;
      continue;
    }

    const x = token[0];
    const y = token[1];
    const primaryPath = token.slice(3);
    const isRenameOrCopy = x === "R" || x === "C" || y === "R" || y === "C";

    tryAddPath(primaryPath);
    if (isRenameOrCopy) {
      if (idx + 1 < tokens.length) {
        const secondaryPath = tokens[idx + 1];
        if (secondaryPath !== undefined) {
          tryAddPath(secondaryPath);
        }
        idx += 2;
      } else {
        idx += 1;
      }
    } else {
      idx += 1;
    }
  }

  paths.sort(compareUtf16);
  rejectedPaths.sort(compareUtf16);
  overflowSensitivePaths.sort(compareUtf16);
  return { paths, rejectedPaths, overflowSensitivePaths, truncated };
}

function isUnconditionallyBlockedExecutionConfig(lowerNormalizedPath: string): boolean {
  return (
    lowerNormalizedPath === ".git/config" ||
    lowerNormalizedPath === ".git/hooks" ||
    lowerNormalizedPath.startsWith(".git/hooks/") ||
    lowerNormalizedPath === ".gitmodules" ||
    lowerNormalizedPath === ".gitattributes" ||
    lowerNormalizedPath === ".npmrc" ||
    lowerNormalizedPath.endsWith("/.npmrc")
  );
}

function isSensitiveConfigPath(lowerNormalizedPath: string): boolean {
  if (
    isUnconditionallyBlockedExecutionConfig(lowerNormalizedPath) ||
    lowerNormalizedPath === ".git/info" ||
    lowerNormalizedPath.startsWith(".git/info/") ||
    lowerNormalizedPath === ".yarnrc" ||
    lowerNormalizedPath.endsWith("/.yarnrc") ||
    lowerNormalizedPath === ".yarnrc.yml" ||
    lowerNormalizedPath.endsWith("/.yarnrc.yml") ||
    lowerNormalizedPath === ".pnpmfile.cjs" ||
    lowerNormalizedPath.endsWith("/.pnpmfile.cjs") ||
    lowerNormalizedPath === ".husky" ||
    lowerNormalizedPath.startsWith(".husky/") ||
    lowerNormalizedPath === ".claude" ||
    lowerNormalizedPath.startsWith(".claude/") ||
    lowerNormalizedPath === ".cursor" ||
    lowerNormalizedPath.startsWith(".cursor/") ||
    lowerNormalizedPath === ".gemini" ||
    lowerNormalizedPath.startsWith(".gemini/") ||
    lowerNormalizedPath === ".agents" ||
    lowerNormalizedPath.startsWith(".agents/") ||
    lowerNormalizedPath === ".windsurf" ||
    lowerNormalizedPath.startsWith(".windsurf/") ||
    lowerNormalizedPath === ".cursorrules" ||
    lowerNormalizedPath.endsWith("/.cursorrules") ||
    lowerNormalizedPath === ".windsurfrules" ||
    lowerNormalizedPath.endsWith("/.windsurfrules") ||
    lowerNormalizedPath === ".github/copilot-instructions.md" ||
    lowerNormalizedPath === ".github/instructions" ||
    lowerNormalizedPath.startsWith(".github/instructions/") ||
    lowerNormalizedPath.startsWith(".github/workflows/") ||
    lowerNormalizedPath === ".vscode/tasks.json" ||
    lowerNormalizedPath === ".vscode/settings.json" ||
    lowerNormalizedPath === ".vscode/launch.json" ||
    lowerNormalizedPath === ".mcp.json" ||
    lowerNormalizedPath === "mcp.json" ||
    lowerNormalizedPath.endsWith("/.mcp.json") ||
    lowerNormalizedPath.endsWith("/mcp.json")
  ) {
    return true;
  }

  const baseName = path.posix.basename(lowerNormalizedPath);
  return (
    baseName === "claude.md" ||
    baseName === "agents.md" ||
    baseName === "gemini.md" ||
    baseName === "skill.md"
  );
}

function isRejectedSensitiveConfig(cleanRejected: string): boolean {
  const lower = cleanRejected
    .replace(/[\\/]+$/, "")
    .replaceAll("\\", "/")
    .normalize("NFC")
    .toLowerCase();
  return (
    isSensitiveConfigPath(lower) ||
    lower === ".git" ||
    lower.startsWith(".git/") ||
    lower === ".github/workflows" ||
    lower === ".github/instructions"
  );
}

function findUnquotedClosingBracket(line: string, startIdx = 0): number {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = startIdx; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === "]" && !inSingle && !inDouble) {
      return i;
    }
  }
  return -1;
}

function extractQuotedTomlItems(chunk: string): string[] {
  const items: string[] = [];
  let i = 0;
  while (i < chunk.length) {
    const ch = chunk[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let val = "";
      let escaped = false;
      i += 1;
      while (i < chunk.length) {
        const c = chunk[i];
        if (c === undefined) {
          break;
        }
        if (escaped) {
          val += c;
          escaped = false;
          i += 1;
          continue;
        }
        if (c === "\\" && quote === '"') {
          escaped = true;
          i += 1;
          continue;
        }
        if (c === quote) {
          items.push(val);
          i += 1;
          break;
        }
        val += c;
        i += 1;
      }
    } else {
      i += 1;
    }
  }
  return items;
}

function stripTomlInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === "#" && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteTomlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function safeParseJsonObject(content: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(content);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch (err: unknown) {
    process.stderr.write(
      `[drift-verifier] Skipping malformed JSON manifest: ${stripFilesystemPaths(String(err))}\n`
    );
    return null;
  }
}

function parsePep508Requirement(spec: string): ExtractedManifestDependency | null {
  const cleaned = spec.trim();
  if (cleaned.length === 0 || cleaned.startsWith("-")) {
    return null;
  }
  const withoutEnvMarker = cleaned.split(";")[0]?.trim() ?? "";
  const match =
    /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(?:===|==|~=|>=|<=|!=|>|<)\s*([^\s,;]+))?/.exec(
      withoutEnvMarker
    );
  if (match?.[1] === undefined) {
    return null;
  }
  return {
    name: match[1],
    versionSpec: (match[2] ?? "").trim()
  };
}

function extractPackageJsonDeps(content: string): ExtractedManifestDependency[] {
  const pkg = safeParseJsonObject(content);
  if (pkg === null) {
    return [];
  }
  const deps: ExtractedManifestDependency[] = [];
  for (const field of ["dependencies", "optionalDependencies", "peerDependencies"] as const) {
    if (!Object.hasOwn(pkg, field)) {
      continue;
    }
    const section = pkg[field];
    if (typeof section !== "object" || section === null || Array.isArray(section)) {
      continue;
    }
    const record = section as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    for (const key of keys) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key) || !Object.hasOwn(record, key)) {
        continue;
      }
      const val = record[key];
      if (typeof val === "string" && key.trim().length > 0) {
        deps.push({ name: key.trim(), versionSpec: val.trim() });
      }
    }
  }
  return deps;
}

function extractCargoTomlDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  let section = "";
  let currentSubDepName: string | null = null;
  let currentSubDepPackage: string | null = null;
  let currentSubDepVersion = "";

  const flushSubDep = (): void => {
    if (currentSubDepName !== null) {
      const resolvedName =
        currentSubDepPackage !== null && currentSubDepPackage.length > 0
          ? currentSubDepPackage
          : currentSubDepName;
      deps.push({ name: resolvedName, versionSpec: currentSubDepVersion });
      currentSubDepName = null;
      currentSubDepPackage = null;
      currentSubDepVersion = "";
    }
  };

  const isRuntimeDepsSection = (sec: string): boolean => {
    if (sec === "dependencies") {
      return true;
    }
    if (!sec.startsWith("target.")) {
      return false;
    }
    return (
      sec.endsWith(".dependencies") &&
      !sec.endsWith(".dev-dependencies") &&
      !sec.endsWith(".build-dependencies")
    );
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = stripTomlInlineComment(rawLine).trim();
    if (line.length === 0) {
      continue;
    }
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch?.[1] !== undefined) {
      flushSubDep();
      section = sectionMatch[1].trim();
      if (section.startsWith("dependencies.")) {
        const subName = unquoteTomlScalar(section.slice("dependencies.".length));
        if (subName.length > 0) {
          currentSubDepName = subName;
        }
      } else if (section.startsWith("target.")) {
        const targetDepsIdx = section.indexOf(".dependencies.");
        if (targetDepsIdx !== -1) {
          const subName = unquoteTomlScalar(
            section.slice(targetDepsIdx + ".dependencies.".length)
          );
          if (subName.length > 0) {
            currentSubDepName = subName;
          }
        }
      }
      continue;
    }

    if (currentSubDepName !== null) {
      const verMatch = /^version\s*=\s*(.+)$/.exec(line);
      if (verMatch?.[1] !== undefined) {
        currentSubDepVersion = unquoteTomlScalar(verMatch[1]);
        continue;
      }
      const pkgMatch = /^package\s*=\s*(.+)$/.exec(line);
      if (pkgMatch?.[1] !== undefined) {
        currentSubDepPackage = unquoteTomlScalar(pkgMatch[1]);
      }
      continue;
    }

    if (!isRuntimeDepsSection(section)) {
      continue;
    }

    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const rawName = unquoteTomlScalar(line.slice(0, eqIdx));
    const rawValue = line.slice(eqIdx + 1).trim();
    if (rawName.length === 0) {
      continue;
    }

    if (rawValue.startsWith("{")) {
      const pkgField = /(?:^|[{,\s])package\s*=\s*["']([^"']+)["']/.exec(rawValue);
      const verField = /(?:^|[{,\s])version\s*=\s*["']([^"']+)["']/.exec(rawValue);
      const resolvedName = pkgField?.[1]?.trim();
      deps.push({
        name: resolvedName !== undefined && resolvedName.length > 0 ? resolvedName : rawName,
        versionSpec: verField?.[1]?.trim() ?? ""
      });
    } else {
      deps.push({ name: rawName, versionSpec: unquoteTomlScalar(rawValue) });
    }
  }
  flushSubDep();
  return deps;
}

function extractPyprojectTomlDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  let section = "";
  let inPep621Array = false;

  const parseArrayItems = (chunk: string): void => {
    for (const item of extractQuotedTomlItems(chunk)) {
      const parsed = parsePep508Requirement(item);
      if (parsed !== null) {
        deps.push(parsed);
      }
    }
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = stripTomlInlineComment(rawLine).trim();
    if (line.length === 0) {
      continue;
    }

    if (inPep621Array) {
      const closeIdx = findUnquotedClosingBracket(line, 0);
      if (closeIdx !== -1) {
        parseArrayItems(line.slice(0, closeIdx));
        inPep621Array = false;
      } else {
        parseArrayItems(line);
      }
      continue;
    }

    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch?.[1] !== undefined) {
      section = sectionMatch[1].trim();
      continue;
    }

    if ((section === "" || section === "project") && /^dependencies\s*=\s*\[/.test(line)) {
      const openIdx = line.indexOf("[");
      const closeIdx = findUnquotedClosingBracket(line, openIdx + 1);
      if (closeIdx !== -1) {
        parseArrayItems(line.slice(openIdx + 1, closeIdx));
      } else {
        parseArrayItems(line.slice(openIdx + 1));
        inPep621Array = true;
      }
      continue;
    }

    if (section === "tool.poetry.dependencies") {
      const eqIdx = line.indexOf("=");
      if (eqIdx === -1) {
        continue;
      }
      const rawName = unquoteTomlScalar(line.slice(0, eqIdx));
      if (rawName.length === 0 || rawName.toLowerCase() === "python") {
        continue;
      }
      const rawValue = line.slice(eqIdx + 1).trim();
      if (rawValue.startsWith("{")) {
        const verField = /(?:^|[{,\s])version\s*=\s*["']([^"']+)["']/.exec(rawValue);
        deps.push({ name: rawName, versionSpec: verField?.[1]?.trim() ?? "" });
      } else {
        deps.push({ name: rawName, versionSpec: unquoteTomlScalar(rawValue) });
      }
    }
  }

  return deps;
}

function extractRequirementsTxtDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.replace(/(?:^|\s)#.*$/, "").trim();
    if (line.length === 0) {
      continue;
    }

    const editableMatch = /^(?:-e|--editable(?:=|\s+))(.+)$/.exec(line);
    if (editableMatch?.[1] !== undefined) {
      const target = editableMatch[1].trim();
      if (target.length > 0) {
        const safeTarget = stripUrlCredentials(target);
        if (safeTarget.length > 0) {
          deps.push({ name: safeTarget, versionSpec: "editable" });
        }
      }
      continue;
    }

    const indexMatch = /^(?:--index-url|-i)(?:=|\s+)(.+)$/.exec(line);
    if (indexMatch?.[1] !== undefined) {
      const rawUrl = indexMatch[1].trim();
      const safeUrl = stripUrlCredentials(rawUrl);
      if (safeUrl.length > 0) {
        deps.push({ name: `index-url:${safeUrl}`, versionSpec: safeUrl });
      }
      continue;
    }

    const extraIndexMatch = /^--extra-index-url(?:=|\s+)(.+)$/.exec(line);
    if (extraIndexMatch?.[1] !== undefined) {
      const rawUrl = extraIndexMatch[1].trim();
      const safeUrl = stripUrlCredentials(rawUrl);
      if (safeUrl.length > 0) {
        deps.push({ name: `extra-index-url:${safeUrl}`, versionSpec: safeUrl });
      }
      continue;
    }

    const parsed = parsePep508Requirement(line);
    if (parsed !== null) {
      deps.push(parsed);
    }
  }
  return deps;
}

function extractGoModDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  let inRequireBlock = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = (rawLine.split("//")[0] ?? "").trim();
    if (line.length === 0) {
      continue;
    }
    if (inRequireBlock) {
      if (line === ")") {
        inRequireBlock = false;
        continue;
      }
      const match = /^([^\s]+)\s+([^\s]+)/.exec(line);
      if (match?.[1] !== undefined && match[2] !== undefined) {
        deps.push({ name: match[1], versionSpec: match[2] });
      }
      continue;
    }
    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      continue;
    }
    const singleMatch = /^require\s+([^\s(]+)\s+([^\s]+)/.exec(line);
    if (singleMatch?.[1] !== undefined && singleMatch[2] !== undefined) {
      deps.push({ name: singleMatch[1], versionSpec: singleMatch[2] });
    }
  }

  return deps;
}

function stripBlockCommentsLinear(content: string): string {
  let result = "";
  let cursor = 0;
  while (cursor < content.length) {
    const openIdx = content.indexOf("/*", cursor);
    if (openIdx === -1) {
      result += content.slice(cursor);
      break;
    }
    result += content.slice(cursor, openIdx);
    const closeIdx = content.indexOf("*/", openIdx + 2);
    if (closeIdx === -1) {
      result += " ";
      break;
    }
    result += " ";
    cursor = closeIdx + 2;
  }
  return result;
}

function extractGradleDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  const stripped = stripBlockCommentsLinear(content);
  const lineRe =
    /\b(?:implementation|api|modImplementation|compileOnly|runtimeOnly)\s*(?:\(\s*)?["']([^"':\s]+:[^"':\s]+)(?::([^"'\s)]+))?["']\s*\)?/g;

  for (const rawLine of stripped.split(/\r?\n/)) {
    const line = (rawLine.split("//")[0] ?? "").trim();
    if (line.length === 0) {
      continue;
    }
    lineRe.lastIndex = 0;
    let m = lineRe.exec(line);
    while (m !== null) {
      if (m[1] !== undefined) {
        deps.push({
          name: m[1].trim(),
          versionSpec: (m[2] ?? "").trim()
        });
      }
      m = lineRe.exec(line);
    }
  }

  return deps;
}

function extractFabricModJsonDeps(content: string): ExtractedManifestDependency[] {
  const parsed = safeParseJsonObject(content);
  if (parsed === null || !Object.hasOwn(parsed, "depends")) {
    return [];
  }
  const depends = parsed["depends"];
  if (typeof depends !== "object" || depends === null || Array.isArray(depends)) {
    return [];
  }
  const record = depends as Record<string, unknown>;
  const deps: ExtractedManifestDependency[] = [];
  for (const key of Object.keys(record).sort(compareUtf16)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key) || !Object.hasOwn(record, key)) {
      continue;
    }
    const val = record[key];
    if (typeof val === "string") {
      deps.push({ name: key.trim(), versionSpec: val.trim() });
    } else if (Array.isArray(val) && typeof val[0] === "string") {
      deps.push({ name: key.trim(), versionSpec: val[0].trim() });
    }
  }
  return deps;
}

function parseWheelEntry(rawWheel: string): ExtractedManifestDependency | null {
  const trimmed = rawWheel.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const base = path.posix.basename(trimmed.replaceAll("\\", "/"));
  if (base.endsWith(".whl")) {
    const parts = base.slice(0, -4).split("-");
    if (parts.length >= 2 && parts[0] !== undefined && parts[1] !== undefined) {
      return {
        name: parts[0].replaceAll("_", "-"),
        versionSpec: parts[1]
      };
    }
  }
  return parsePep508Requirement(trimmed) ?? { name: trimmed, versionSpec: "" };
}

function extractBlenderManifestDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  let inWheelsArray = false;

  const parseWheels = (chunk: string): void => {
    for (const item of extractQuotedTomlItems(chunk)) {
      const parsed = parseWheelEntry(item);
      if (parsed !== null) {
        deps.push(parsed);
      }
    }
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = stripTomlInlineComment(rawLine).trim();
    if (line.length === 0) {
      continue;
    }

    if (inWheelsArray) {
      const closeIdx = findUnquotedClosingBracket(line, 0);
      if (closeIdx !== -1) {
        parseWheels(line.slice(0, closeIdx));
        inWheelsArray = false;
      } else {
        parseWheels(line);
      }
      continue;
    }

    const minVerMatch = /^blender_version_min\s*=\s*(.+)$/.exec(line);
    if (minVerMatch?.[1] !== undefined) {
      const ver = unquoteTomlScalar(minVerMatch[1]);
      if (ver.length > 0) {
        deps.push({ name: "blender", versionSpec: ver });
      }
      continue;
    }

    if (/^wheels\s*=\s*\[/.test(line)) {
      const openIdx = line.indexOf("[");
      const closeIdx = findUnquotedClosingBracket(line, openIdx + 1);
      if (closeIdx !== -1) {
        parseWheels(line.slice(openIdx + 1, closeIdx));
      } else {
        parseWheels(line.slice(openIdx + 1));
        inWheelsArray = true;
      }
    }
  }

  return deps;
}

function stripIniComment(line: string): string {
  const semiIdx = line.indexOf(";");
  const hashIdx = line.indexOf("#");
  let cut = line.length;
  if (semiIdx !== -1 && semiIdx < cut) {
    cut = semiIdx;
  }
  if (hashIdx !== -1 && hashIdx < cut) {
    cut = hashIdx;
  }
  return line.slice(0, cut);
}

function parsePlatformIoDepToken(rawToken: string): ExtractedManifestDependency | null {
  const cleaned = rawToken.trim();
  if (cleaned.length === 0) {
    return null;
  }
  const atIdx = cleaned.indexOf("@");
  if (atIdx > 0) {
    const name = cleaned.slice(0, atIdx).trim();
    const versionSpec = cleaned.slice(atIdx + 1).trim();
    if (name.length > 0) {
      return { name, versionSpec };
    }
  }
  return { name: cleaned, versionSpec: "" };
}

function extractPlatformIoIniDeps(content: string): ExtractedManifestDependency[] {
  const deps: ExtractedManifestDependency[] = [];
  let inLibDeps = false;

  const addTokens = (rawValue: string): void => {
    for (const part of rawValue.split(",")) {
      const parsed = parsePlatformIoDepToken(part);
      if (parsed !== null) {
        deps.push(parsed);
      }
    }
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const noComment = stripIniComment(rawLine);
    const trimmed = noComment.trim();
    if (trimmed.length === 0) {
      continue;
    }

    if (trimmed.startsWith("[")) {
      inLibDeps = false;
      continue;
    }

    const isIndented = rawLine.startsWith(" ") || rawLine.startsWith("\t");
    if (inLibDeps && isIndented && !trimmed.includes("=")) {
      addTokens(trimmed);
      continue;
    }
    inLibDeps = false;

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();

    if (key === "lib_deps") {
      inLibDeps = true;
      if (val.length > 0) {
        addTokens(val);
      }
    } else if (key === "platform" || key === "framework") {
      if (val.length > 0) {
        addTokens(val);
      }
    }
  }

  return deps;
}

/**
 * Pure zero-dependency parser extracting runtime dependency declarations across all
 * 8 universal software categories from bounded manifest file contents.
 */
export function extractManifestDependencies(
  manifestName: string,
  content: string
): ExtractedManifestDependency[] {
  const baseName = path.posix.basename(manifestName.replaceAll("\\", "/"));
  let rawDeps: ExtractedManifestDependency[] = [];

  if (baseName === "package.json") {
    rawDeps = extractPackageJsonDeps(content);
  } else if (baseName === "Cargo.toml") {
    rawDeps = extractCargoTomlDeps(content);
  } else if (baseName === "pyproject.toml") {
    rawDeps = extractPyprojectTomlDeps(content);
  } else if (baseName === "requirements.txt") {
    rawDeps = extractRequirementsTxtDeps(content);
  } else if (baseName === "go.mod") {
    rawDeps = extractGoModDeps(content);
  } else if (baseName === "build.gradle" || baseName === "build.gradle.kts") {
    rawDeps = extractGradleDeps(content);
  } else if (baseName === "fabric.mod.json") {
    rawDeps = extractFabricModJsonDeps(content);
  } else if (baseName === "blender_manifest.toml") {
    rawDeps = extractBlenderManifestDeps(content);
  } else if (baseName === "platformio.ini") {
    rawDeps = extractPlatformIoIniDeps(content);
  }

  const deduped = new Map<string, ExtractedManifestDependency>();
  for (const dep of rawDeps) {
    const cleanName = sanitizeExternalText(dep.name, 160);
    if (cleanName.length === 0) {
      continue;
    }
    const cleanSpec = sanitizeExternalText(dep.versionSpec, 128);
    const key = cleanName.toLowerCase();
    if (!deduped.has(key)) {
      deduped.set(key, { name: cleanName, versionSpec: cleanSpec });
    }
  }

  return Array.from(deduped.values()).sort((a, b) =>
    compareUtf16(a.name.toLowerCase(), b.name.toLowerCase())
  );
}

function parseConcreteMajorMinor(versionSpec: string): { major: number; minor: number } | null {
  const trimmed = versionSpec.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "*" ||
    trimmed.includes("||") ||
    trimmed.includes(",") ||
    trimmed.startsWith("<") ||
    /^>(?!=)/.test(trimmed) ||
    trimmed.startsWith("!")
  ) {
    return null;
  }
  const stripped = trimmed.replace(/^(?:>=|\^|~|=|v|V|\s)+/, "");
  if (/[\s,]/.test(stripped)) {
    return null;
  }
  const match = /^(\d+)\.(\d+)/.exec(stripped);
  if (match?.[1] === undefined || match[2] === undefined) {
    return null;
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor)) {
    return null;
  }
  return { major, minor };
}

function isPlaceholderCredential(user: string, pass: string): boolean {
  const lowerUser = user.trim().toLowerCase();
  const lowerPass = pass.trim().toLowerCase();
  if (
    lowerUser.includes("${") ||
    lowerUser.includes("{{") ||
    lowerUser.includes("<") ||
    lowerPass.includes("${") ||
    lowerPass.includes("{{") ||
    lowerPass.includes("<")
  ) {
    return true;
  }
  return PLACEHOLDER_CRED_VALUES.has(lowerUser) && PLACEHOLDER_CRED_VALUES.has(lowerPass);
}

function extractCommentPortion(line: string, ext: string): string | null {
  let slashIdx = -1;
  let searchFrom = 0;
  while (searchFrom < line.length) {
    const candidateIdx = line.indexOf("//", searchFrom);
    if (candidateIdx === -1) {
      break;
    }
    if (candidateIdx === 0 || line[candidateIdx - 1] !== ":") {
      slashIdx = candidateIdx;
      break;
    }
    searchFrom = candidateIdx + 2;
  }

  const blockIdx = line.indexOf("/*");

  let earliest = -1;
  if (slashIdx !== -1) {
    earliest = slashIdx;
  }
  if (blockIdx !== -1 && (earliest === -1 || blockIdx < earliest)) {
    earliest = blockIdx;
  }
  if (ext === ".py" || ext === ".gd") {
    const hashIdx = line.indexOf("#");
    if (hashIdx !== -1 && (earliest === -1 || hashIdx < earliest)) {
      earliest = hashIdx;
    }
  }
  if (ext === ".lua") {
    const luaDash = line.indexOf("--");
    if (luaDash !== -1 && (earliest === -1 || luaDash < earliest)) {
      earliest = luaDash;
    }
  }
  if (earliest !== -1) {
    return line.slice(earliest);
  }
  if (line.trimStart().startsWith("*")) {
    return line.trimStart();
  }
  return null;
}

function scanTextFileHygiene(
  relPath: string,
  content: string,
  pushFinding: (finding: Omit<DriftFinding, "id">) => void
): void {
  const ext = path.posix.extname(relPath.toLowerCase());
  const isCodeFile = CODE_FILE_EXTENSIONS.has(ext);
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const lineNum = i + 1;

    if (isCodeFile) {
      const commentText = extractCommentPortion(line, ext);
      if (commentText !== null) {
        for (const marker of DIRECTIVE_MARKERS) {
          if (marker.regex.test(commentText)) {
            pushFinding({
              severity: "MEDIUM",
              code: "SHORTCUT_MARKER_DETECTED",
              path: relPath,
              detail: `Shortcut directive ${marker.label} detected at line ${lineNum} in ${relPath}.`,
              remediation: `Remove ${marker.label} and resolve the underlying type or lint issue cleanly.`
            });
          }
        }

        for (const wordCheck of COMMENT_SHORTCUT_WORD_CHECKS) {
          if (wordCheck.regex.test(commentText)) {
            pushFinding({
              severity: "MEDIUM",
              code: "SHORTCUT_MARKER_DETECTED",
              path: relPath,
              detail: `Shortcut marker ${wordCheck.label} detected in comment at line ${lineNum} in ${relPath}.`,
              remediation: `Resolve or remove the deferred ${wordCheck.label} marker before finalizing BUILD.`
            });
          }
        }
      }
    }

    let leakCategory: string | null = null;
    if (PRIVATE_KEY_HEADER_RE.test(line)) {
      leakCategory = "private-key-block";
    } else if (GITHUB_PAT_RE.test(line)) {
      leakCategory = "github-token";
    } else if (SECRET_API_KEY_RE.test(line)) {
      leakCategory = "secret-api-key";
    } else {
      URL_CREDENTIALS_RE.lastIndex = 0;
      let credMatch = URL_CREDENTIALS_RE.exec(line);
      while (credMatch !== null) {
        const user = credMatch[2] ?? "";
        const pass = credMatch[3] ?? "";
        if (!isPlaceholderCredential(user, pass)) {
          leakCategory = "embedded-url-credentials";
          break;
        }
        credMatch = URL_CREDENTIALS_RE.exec(line);
      }
    }

    if (leakCategory !== null) {
      pushFinding({
        severity: "CRITICAL",
        code: "CREDENTIAL_LEAK_RISK",
        path: relPath,
        detail: `Potential hardcoded credential (${leakCategory}) detected at line ${lineNum} in ${relPath} (value redacted).`,
        remediation:
          "Remove the hardcoded secret from source control, rotate the credential immediately, and load via environment secrets."
      });
    }
  }
}

function checkDiskContainment(
  canonicalRoot: string,
  relPath: string,
  fsHooks?: WorkspaceFsHooks
): {
  readonly exists: boolean;
  readonly escaped: boolean;
  readonly isRegularFile: boolean;
  readonly resolvedPath?: string;
} {
  const lstatFn = fsHooks?.lstat ?? lstatSync;
  const realpathFn = fsHooks?.realpath ?? realpathSync.native;
  const segments = relPath.split("/");
  const absPath = path.resolve(canonicalRoot, ...segments);
  if (!isWithinRoot(canonicalRoot, absPath)) {
    return { exists: true, escaped: true, isRegularFile: false };
  }

  let stats;
  try {
    stats = lstatFn(absPath);
  } catch (err: unknown) {
    const code = getFsErrorCode(err);
    if (code === "ENOENT") {
      for (let i = 1; i < segments.length; i += 1) {
        const ancestorAbs = path.resolve(canonicalRoot, ...segments.slice(0, i));
        if (!isWithinRoot(canonicalRoot, ancestorAbs)) {
          return { exists: true, escaped: true, isRegularFile: false };
        }
        try {
          lstatFn(ancestorAbs);
        } catch (ancErr: unknown) {
          if (getFsErrorCode(ancErr) === "ENOENT") {
            break;
          }
          return { exists: true, escaped: true, isRegularFile: false };
        }
        try {
          const ancestorResolved = realpathFn(ancestorAbs);
          if (!isWithinRoot(canonicalRoot, ancestorResolved)) {
            return { exists: true, escaped: true, isRegularFile: false };
          }
        } catch (ancRealErr: unknown) {
          process.stderr.write(
            `[drift-verifier] Ancestor symlink or path containment check failed: ${stripFilesystemPaths(String(ancRealErr))}\n`
          );
          return { exists: true, escaped: true, isRegularFile: false };
        }
      }
      return { exists: false, escaped: false, isRegularFile: false };
    }
    return { exists: true, escaped: true, isRegularFile: false };
  }

  try {
    const resolved = realpathFn(absPath);
    if (!isWithinRoot(canonicalRoot, resolved)) {
      return { exists: true, escaped: true, isRegularFile: false };
    }
    return {
      exists: true,
      escaped: false,
      isRegularFile: !stats.isSymbolicLink() && stats.isFile(),
      resolvedPath: resolved
    };
  } catch (err: unknown) {
    process.stderr.write(
      `[drift-verifier] Symlink or path containment check failed: ${stripFilesystemPaths(String(err))}\n`
    );
    return { exists: true, escaped: true, isRegularFile: false };
  }
}

function renderDriftReportMarkdown(params: {
  readonly projectHandle: string;
  readonly taskId: string | undefined;
  readonly verdict: DriftVerdict;
  readonly detectionMode: DriftDetectionMode;
  readonly manifestHash: string;
  readonly blueprintHash: string;
  readonly tasksHash: string;
  readonly workspaceHash: string;
  readonly reportHash: string;
  readonly verifiedAt: string;
  readonly summary: DriftSummary;
  readonly findings: readonly DriftFinding[];
  readonly fixDirectives: readonly string[];
}): string {
  const lines: string[] = [
    "# Build Drift & Conformance Report",
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Project Handle | \`${escapeMarkdownTableCell(params.projectHandle, 64)}\` |`,
    `| Scope | \`${params.taskId !== undefined ? escapeMarkdownTableCell(params.taskId, 32) : "ALL_TASKS"}\` |`,
    `| Verdict | \`${params.verdict}\` |`,
    `| Detection Mode | \`${params.detectionMode}\` |`,
    `| Manifest Hash | \`${params.manifestHash}\` |`,
    `| Blueprint Hash | \`${params.blueprintHash}\` |`,
    `| Tasks Hash | \`${params.tasksHash}\` |`,
    `| Workspace Hash | \`${params.workspaceHash}\` |`,
    `| Report Hash | \`${params.reportHash}\` |`,
    `| Verified At | \`${escapeMarkdownTableCell(params.verifiedAt, 64)}\` |`,
    "",
    "## Summary",
    "",
    "| Metric | Count |",
    "| --- | --- |",
    `| Files Checked | ${params.summary.filesChecked} |`,
    `| Out-of-Whitelist Files | ${params.summary.outOfWhitelistCount} |`,
    `| Missing Expected Files | ${params.summary.missingExpectedCount} |`,
    `| Sensitive Config Drift | ${params.summary.sensitiveConfigCount} |`,
    `| Stack & Dependency Drift | ${params.summary.stackDriftCount} |`,
    `| Hygiene & Secret Issues | ${params.summary.hygieneIssueCount} |`,
    `| Craft & Asset Issues | ${params.summary.craftIssueCount} |`,
    `| OWASP Security Issues | ${params.summary.securityIssueCount} |`,
    `| Critical | ${params.summary.criticalCount} |`,
    `| High | ${params.summary.highCount} |`,
    `| Medium | ${params.summary.mediumCount} |`,
    `| Low | ${params.summary.lowCount} |`,
    `| Info | ${params.summary.infoCount} |`,
    "",
    "## Findings",
    ""
  ];

  if (params.findings.length === 0) {
    lines.push("No drift or conformance violations detected.");
  } else {
    lines.push("| ID | Severity | Code | Path | Detail | Remediation |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const finding of params.findings) {
      lines.push(
        `| ${escapeMarkdownTableCell(finding.id, 32)} | ${finding.severity} | ${finding.code} | ${escapeMarkdownTableCell(finding.path ?? "-", 240)} | ${escapeMarkdownTableCell(finding.detail, 500)} | ${escapeMarkdownTableCell(finding.remediation, 400)} |`
      );
    }
  }

  if (params.fixDirectives.length > 0) {
    lines.push("", "## Actionable Fix Directives", "");
    for (const directive of params.fixDirectives) {
      lines.push(`- ${sanitizeMarkdownText(directive, 400)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

function assertValidBuildPreconditions(project: ProjectState): {
  readonly manifestHash: string;
  readonly blueprintHash: string;
  readonly tasksHash: string;
  readonly mode: "greenfield" | "brownfield";
  readonly blueprint: BlueprintContract;
  readonly stackLock: readonly BlueprintStackEntry[];
  readonly tasks: readonly MicroTask[];
} {
  if (project.currentPhase !== "BUILD") {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      `Build conformance verification requires project phase BUILD; current phase is ${project.currentPhase}.`
    );
  }

  if (project.research === undefined) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Project is missing required ResearchContract."
    );
  }

  const unresolved = project.research.blockingIssues.filter((issue) => !issue.resolved);
  if (unresolved.length > 0) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      `Project has ${unresolved.length} unresolved research blocking issue(s).`
    );
  }

  if (!isBlueprintContractV1(project.blueprint)) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Project is missing a locked v1 BlueprintContract."
    );
  }

  if (!isTaskGraphContractV1(project.taskGraph)) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Project is missing a locked v1 TaskGraphContract."
    );
  }

  if (
    project.research.manifestHash !== project.blueprint.manifestHash ||
    project.blueprint.manifestHash !== project.taskGraph.manifestHash
  ) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Hash-chain integrity violation: manifestHash mismatch across research, blueprint, and taskGraph."
    );
  }

  if (project.blueprint.blueprintHash !== project.taskGraph.blueprintHash) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Hash-chain integrity violation: blueprintHash mismatch between blueprint and taskGraph."
    );
  }

  if (
    project.blueprint.projectHandle !== project.projectHandle ||
    project.taskGraph.projectHandle !== project.projectHandle
  ) {
    throw new DriftVerifierError(
      "INVALID_BUILD_STATE",
      "Project handle mismatch across persisted blueprint or taskGraph contracts."
    );
  }

  return {
    manifestHash: project.research.manifestHash,
    blueprintHash: project.blueprint.blueprintHash,
    tasksHash: project.taskGraph.tasksHash,
    mode: project.blueprint.mode,
    blueprint: project.blueprint,
    stackLock: project.blueprint.stackLock,
    tasks: project.taskGraph.tasks
  };
}

/**
 * Strictly read-only, deterministic Closed-Loop Drift & Conformance Verifier auditing
 * real workspace changes and manifests against locked BlueprintContract & TaskGraphContract.
 */
export async function verifyBuildConformance(
  input: VerifyBuildConformanceInput
): Promise<DriftReportContract> {
  const locked = assertValidBuildPreconditions(input.project);

  let selectedTask: MicroTask | undefined;
  if (input.taskId !== undefined) {
    selectedTask = locked.tasks.find((t) => t.id === input.taskId);
    if (selectedTask === undefined) {
      throw new DriftVerifierError(
        "UNKNOWN_TASK_ID",
        `Unknown task ID "${sanitizeMarkdownText(input.taskId, 32)}" in project task graph.`
      );
    }
  }

  let canonicalRoot: string;
  let workspaceHash: string;
  let detectedManifestPaths: string[] = [];
  let workspaceScanSymlinkEscaped = false;
  try {
    const validatedRoot = validateWorkspaceRootInput(input.workspaceRoot);
    const lstatFn = input.fsHooks?.lstat ?? lstatSync;
    const realpathFn = input.fsHooks?.realpath ?? realpathSync.native;
    canonicalRoot = realpathFn(validatedRoot);
    if (!lstatFn(canonicalRoot).isDirectory()) {
      throw new DriftVerifierError(
        "WORKSPACE_VERIFICATION_ERROR",
        "Workspace root path is not a directory."
      );
    }
    try {
      const workspaceScan = inspectWorkspace(canonicalRoot, input.fsHooks);
      workspaceHash = workspaceScan.workspaceHash;
      detectedManifestPaths = workspaceScan.detectedManifests.map((m) => m.relativePath);
    } catch (scanErr: unknown) {
      if (scanErr instanceof WorkspaceError && scanErr.code === "SYMLINK_ESCAPED") {
        workspaceScanSymlinkEscaped = true;
        workspaceHash = sha256CanonicalJson({ workspaceSymlinkEscaped: true });
      } else {
        throw scanErr;
      }
    }
  } catch (err: unknown) {
    if (err instanceof DriftVerifierError) {
      throw err;
    }
    if (err instanceof WorkspaceError) {
      throw new DriftVerifierError(
        "WORKSPACE_VERIFICATION_ERROR",
        stripFilesystemPaths(err.message),
        err
      );
    }
    throw new DriftVerifierError(
      "WORKSPACE_VERIFICATION_ERROR",
      "Failed to validate or inspect workspace root directory.",
      err
    );
  }

  type RawDriftFinding = Omit<DriftFinding, "id"> & { readonly fixDirective?: string | undefined };
  const rawFindings: RawDriftFinding[] = [];
  const symlinkEscapePaths = new Set<string>();
  const checkedPathSet = new Set<string>();
  const addCheckedPath = (relPath: string): void => {
    checkedPathSet.add(relPath.normalize("NFC").toLowerCase());
  };

  const pushFinding = (finding: RawDriftFinding): void => {
    const cleanPath =
      finding.path !== undefined ? sanitizeExternalText(finding.path, 240) : undefined;
    const cleanDirective =
      finding.fixDirective !== undefined
        ? sanitizeExternalText(finding.fixDirective, 400)
        : undefined;
    rawFindings.push({
      severity: finding.severity,
      code: finding.code,
      ...(cleanPath !== undefined && cleanPath.length > 0 ? { path: cleanPath } : {}),
      detail: sanitizeExternalText(finding.detail, 500),
      remediation: sanitizeExternalText(finding.remediation, 400),
      ...(cleanDirective !== undefined && cleanDirective.length > 0
        ? { fixDirective: cleanDirective }
        : {})
    });
  };

  let detectionMode: DriftDetectionMode;
  let normalizedChangedFiles: string[] = [];

  if (input.changedFiles !== undefined) {
    detectionMode = "explicit_files";
    if (input.changedFiles.length > MAX_CHANGED_FILES) {
      throw new DriftVerifierError(
        "INVALID_CHANGED_FILE",
        `changedFiles exceeds maximum allowed count of ${MAX_CHANGED_FILES}.`
      );
    }
    const dedupedByLower = new Map<string, string>();
    for (const rawFile of input.changedFiles) {
      let normalized: string;
      try {
        normalized = normalizeRepoRelativePath(rawFile);
      } catch (err: unknown) {
        if (err instanceof TaskGraphError) {
          throw new DriftVerifierError(
            "INVALID_CHANGED_FILE",
            stripFilesystemPaths(err.message),
            err
          );
        }
        throw err;
      }
      const lowerKey = normalized.normalize("NFC").toLowerCase();
      if (!dedupedByLower.has(lowerKey)) {
        dedupedByLower.set(lowerKey, normalized);
      }
    }
    normalizedChangedFiles = Array.from(dedupedByLower.values()).sort(compareUtf16);
  } else if (hasGitEntry(canonicalRoot)) {
    const runner = input.gitRunner ?? runHardenedGitStatus;
    const gitRes = await runner(canonicalRoot);
    if (!gitRes.ok) {
      detectionMode = "workspace_only";
      pushFinding({
        severity: "INFO",
        code: "GIT_UNAVAILABLE",
        detail:
          "Git status discovery was unavailable or failed; fell back to workspace_only manifest and containment audit.",
        remediation:
          "Ensure git is installed and healthy, or supply explicit changedFiles for targeted diff auditing."
      });
    } else {
      detectionMode = "git_diff";
      const parsed = parseGitPorcelainZ(gitRes.stdout);
      const dedupedByLower = new Map<string, string>();
      for (const relPath of parsed.paths) {
        const lowerKey = relPath.normalize("NFC").toLowerCase();
        if (!dedupedByLower.has(lowerKey)) {
          dedupedByLower.set(lowerKey, relPath);
        }
      }
      normalizedChangedFiles = Array.from(dedupedByLower.values()).sort(compareUtf16);
      if (parsed.truncated) {
        pushFinding({
          severity: "MEDIUM",
          code: "CHANGED_FILES_TRUNCATED",
          detail: `Git working-tree changes exceeded ${MAX_CHANGED_FILES} paths and were truncated.`,
          remediation:
            "Stage or split large change sets into smaller micro-tasks within the 500-file audit bound."
        });
      }
      for (const overflowPath of parsed.overflowSensitivePaths) {
        addCheckedPath(overflowPath);
        pushFinding({
          severity: "CRITICAL",
          code: "SENSITIVE_CONFIG_DRIFT",
          path: overflowPath,
          detail: `Unauthorized modification to sensitive agent or repository execution config "${overflowPath}" (discovered beyond truncation limit).`,
          remediation: `Revert "${overflowPath}" immediately and isolate execution configs from task outputs.`
        });
      }
      for (const rejectedPath of parsed.rejectedPaths) {
        addCheckedPath(rejectedPath);
        if (isRejectedSensitiveConfig(rejectedPath)) {
          pushFinding({
            severity: "CRITICAL",
            code: "SENSITIVE_CONFIG_DRIFT",
            path: rejectedPath,
            detail: `Rejected git path "${rejectedPath}" targets a sensitive agent or repository execution config.`,
            remediation: `Remove or revert "${rejectedPath}" immediately.`
          });
        } else {
          pushFinding({
            severity: "HIGH",
            code: "OUT_OF_WHITELIST_FILE",
            path: rejectedPath,
            detail: `Git reported unnormalizable or nested path "${rejectedPath}" outside the locked TaskGraph fileWhitelist.`,
            remediation: `Remove or clean up "${rejectedPath}" so only approved repository-relative files are modified.`
          });
        }
      }
    }
  } else {
    detectionMode = "workspace_only";
  }

  const allowedLowerSet = new Set<string>();
  const whitelistTasks = selectedTask !== undefined ? [selectedTask] : locked.tasks;
  for (const task of whitelistTasks) {
    for (const allowedFile of task.fileWhitelist) {
      let normalizedAllowed: string;
      try {
        normalizedAllowed = normalizeRepoRelativePath(allowedFile);
      } catch (err: unknown) {
        if (err instanceof TaskGraphError) {
          throw new DriftVerifierError(
            "INVALID_BUILD_STATE",
            stripFilesystemPaths(err.message),
            err
          );
        }
        throw err;
      }
      allowedLowerSet.add(normalizedAllowed.normalize("NFC").toLowerCase());
    }
  }

  const changedLowerSet = new Set<string>();
  for (const relPath of normalizedChangedFiles) {
    addCheckedPath(relPath);
    const lowerKey = relPath.normalize("NFC").toLowerCase();
    changedLowerSet.add(lowerKey);

    if (isUnconditionallyBlockedExecutionConfig(lowerKey)) {
      pushFinding({
        severity: "CRITICAL",
        code: "SENSITIVE_CONFIG_DRIFT",
        path: relPath,
        detail: `Unauthorized modification to sensitive agent or repository execution config "${relPath}" is unconditionally blocked.`,
        remediation: `Revert "${relPath}" immediately; execution and hook configs cannot be whitelisted.`
      });
    } else if (!allowedLowerSet.has(lowerKey)) {
      if (isSensitiveConfigPath(lowerKey)) {
        pushFinding({
          severity: "CRITICAL",
          code: "SENSITIVE_CONFIG_DRIFT",
          path: relPath,
          detail: `Unauthorized modification to sensitive agent or repository execution config "${relPath}".`,
          remediation: `Revert "${relPath}" immediately and isolate execution configs from task outputs.`
        });
      } else {
        pushFinding({
          severity: "HIGH",
          code: "OUT_OF_WHITELIST_FILE",
          path: relPath,
          detail: `Changed file "${relPath}" is outside the locked TaskGraph fileWhitelist.`,
          remediation: `Revert "${relPath}" or recompile the task graph if this file is required by an approved requirement.`
        });
      }
    }

    const containment = checkDiskContainment(canonicalRoot, relPath, input.fsHooks);
    if (containment.escaped) {
      symlinkEscapePaths.add(lowerKey);
      pushFinding({
        severity: "CRITICAL",
        code: "SYMLINK_ESCAPE_DETECTED",
        path: relPath,
        detail: `Changed path "${relPath}" resolves outside the workspace root via symbolic link or traversal.`,
        remediation: `Remove the escaping symlink "${relPath}" and replace it with a contained workspace file.`
      });
    }
  }

  if (selectedTask !== undefined) {
    for (const expectedRaw of selectedTask.fileWhitelist) {
      let expectedRel: string;
      try {
        expectedRel = normalizeRepoRelativePath(expectedRaw);
      } catch (err: unknown) {
        if (err instanceof TaskGraphError) {
          throw new DriftVerifierError(
            "INVALID_BUILD_STATE",
            stripFilesystemPaths(err.message),
            err
          );
        }
        throw err;
      }
      addCheckedPath(expectedRel);
      const lowerExpected = expectedRel.normalize("NFC").toLowerCase();
      const containment = checkDiskContainment(canonicalRoot, expectedRel, input.fsHooks);
      if (!containment.exists) {
        pushFinding({
          severity: "MEDIUM",
          code: "MISSING_EXPECTED_FILE",
          path: expectedRel,
          detail: `Expected file "${expectedRel}" for ${selectedTask.id} does not exist in the workspace.`,
          remediation: `Implement "${expectedRel}" to satisfy ${selectedTask.id} deliverables.`
        });
      } else if (containment.escaped && !symlinkEscapePaths.has(lowerExpected)) {
        symlinkEscapePaths.add(lowerExpected);
        pushFinding({
          severity: "CRITICAL",
          code: "SYMLINK_ESCAPE_DETECTED",
          path: expectedRel,
          detail: `Expected task file "${expectedRel}" resolves outside the workspace root via symbolic link.`,
          remediation: `Remove the escaping symlink "${expectedRel}" and recreate it as a regular contained file.`
        });
      }
    }
  }

  if (workspaceScanSymlinkEscaped && symlinkEscapePaths.size === 0) {
    pushFinding({
      severity: "CRITICAL",
      code: "SYMLINK_ESCAPE_DETECTED",
      detail: "Workspace contains a symbolic link or reparse point that escapes the workspace root.",
      remediation: "Remove all symlinks or junctions pointing outside the workspace root."
    });
  }

  const stackMap = new Map<string, BlueprintStackEntry[]>();
  for (const entry of locked.stackLock) {
    const key = entry.name.trim().toLowerCase();
    const list = stackMap.get(key);
    if (list !== undefined) {
      list.push(entry);
    } else {
      stackMap.set(key, [entry]);
    }
  }

  const brownfieldCandidateSet = new Set<string>();
  if (locked.mode === "brownfield") {
    for (const candidate of input.project.decode.stackCandidates) {
      const candidateKey = candidate.name.trim().toLowerCase();
      if (candidateKey.length > 0) {
        brownfieldCandidateSet.add(candidateKey);
      }
    }
  }

  const manifestCandidatePaths = new Set<string>();
  for (const detectedRelPath of detectedManifestPaths) {
    const baseName = path.posix.basename(detectedRelPath);
    if (SUPPORTED_MANIFEST_BASENAMES.has(baseName)) {
      manifestCandidatePaths.add(detectedRelPath);
    }
  }
  for (const rootManifest of SUPPORTED_ROOT_MANIFESTS) {
    manifestCandidatePaths.add(rootManifest);
  }
  for (const changedRel of normalizedChangedFiles) {
    const baseName = path.posix.basename(changedRel);
    if (SUPPORTED_MANIFEST_BASENAMES.has(baseName)) {
      manifestCandidatePaths.add(changedRel);
    }
  }

  const sortedManifestPaths = Array.from(manifestCandidatePaths).sort(compareUtf16);
  for (const manifestRelPath of sortedManifestPaths) {
    const containment = checkDiskContainment(canonicalRoot, manifestRelPath, input.fsHooks);
    if (
      !containment.exists ||
      containment.escaped ||
      !containment.isRegularFile ||
      containment.resolvedPath === undefined
    ) {
      continue;
    }

    const content = readBoundedTextFile(containment.resolvedPath);
    if (content === null || content.includes("\0")) {
      continue;
    }

    addCheckedPath(manifestRelPath);
    const deps = extractManifestDependencies(manifestRelPath, content);
    const isManifestChanged = changedLowerSet.has(manifestRelPath.normalize("NFC").toLowerCase());
    const shouldCheckUnverified = locked.mode === "greenfield" || isManifestChanged;

    for (const dep of deps) {
      const safeDepName = sanitizeExternalText(stripFilesystemPaths(dep.name), 160);
      const safeDepSpec = sanitizeExternalText(stripFilesystemPaths(dep.versionSpec), 128);
      const depKey = dep.name.trim().toLowerCase();
      const lockedEntries = stackMap.get(depKey);

      if (lockedEntries === undefined || lockedEntries.length === 0) {
        if (shouldCheckUnverified && !brownfieldCandidateSet.has(depKey)) {
          pushFinding({
            severity: "HIGH",
            code: "UNVERIFIED_DEPENDENCY_ADDED",
            path: manifestRelPath,
            detail: `Manifest "${manifestRelPath}" declares unverified dependency "${safeDepName}" absent from Blueprint stackLock.`,
            remediation: `Remove "${safeDepName}" or run stack research and recompile the blueprint to verify and lock it.`
          });
        }
        continue;
      }

      const workspaceSemver = parseConcreteMajorMinor(dep.versionSpec);
      if (workspaceSemver === null) {
        continue;
      }

      for (const stackEntry of lockedEntries) {
        const lockedSemver = parseConcreteMajorMinor(stackEntry.resolvedVersion);
        if (lockedSemver === null) {
          continue;
        }
        const isZeroSeries = lockedSemver.major === 0 || workspaceSemver.major === 0;
        const hasVersionMismatch = isZeroSeries
          ? workspaceSemver.major !== lockedSemver.major ||
            workspaceSemver.minor !== lockedSemver.minor
          : workspaceSemver.major !== lockedSemver.major;
        if (hasVersionMismatch) {
          const safeLockedVersion = sanitizeExternalText(
            stripFilesystemPaths(stackEntry.resolvedVersion),
            128
          );
          const wsLabel = isZeroSeries
            ? `${workspaceSemver.major}.${workspaceSemver.minor}`
            : `major ${workspaceSemver.major}`;
          const lockedLabel = isZeroSeries
            ? `${lockedSemver.major}.${lockedSemver.minor}`
            : `major ${lockedSemver.major}`;
          pushFinding({
            severity: "MEDIUM",
            code: "LOCKED_VERSION_MISMATCH",
            path: manifestRelPath,
            detail: `Dependency "${safeDepName}" in "${manifestRelPath}" specifies "${safeDepSpec}" (${wsLabel}), conflicting with locked version "${safeLockedVersion}" (${lockedLabel}).`,
            remediation: `Pin "${safeDepName}" in "${manifestRelPath}" to ${lockedLabel} matching Blueprint stackLock (${safeLockedVersion}).`
          });
          break;
        }
      }
    }
  }

  if (input.checkStaticHygiene !== false) {
    let hygieneScanned = 0;
    for (const relPath of normalizedChangedFiles) {
      if (hygieneScanned >= MAX_HYGIENE_FILES) {
        break;
      }
      const containment = checkDiskContainment(canonicalRoot, relPath, input.fsHooks);
      if (
        !containment.exists ||
        containment.escaped ||
        !containment.isRegularFile ||
        containment.resolvedPath === undefined
      ) {
        continue;
      }
      const content = readBoundedTextFile(containment.resolvedPath);
      if (content === null || content.includes("\0")) {
        continue;
      }
      hygieneScanned += 1;
      scanTextFileHygiene(relPath, content, pushFinding);
    }

    const craftSecurityResult = runStaticCraftAndSecurityGate({
      project: input.project,
      blueprint: locked.blueprint,
      tasks: locked.tasks,
      selectedTask,
      canonicalRoot,
      changedFiles: normalizedChangedFiles,
      fsHooks: input.fsHooks
    });

    for (const scannedPath of craftSecurityResult.checkedPaths) {
      addCheckedPath(scannedPath);
    }

    for (const finding of craftSecurityResult.findings) {
      if (finding.code === "SYMLINK_ESCAPE_DETECTED" && finding.path !== undefined) {
        const lowerPath = finding.path.normalize("NFC").toLowerCase();
        if (symlinkEscapePaths.has(lowerPath)) {
          continue;
        }
        symlinkEscapePaths.add(lowerPath);
      }
      pushFinding({
        severity: finding.severity,
        code: finding.code,
        ...(finding.path !== undefined ? { path: finding.path } : {}),
        detail: finding.detail,
        remediation: finding.remediation,
        fixDirective: finding.fixDirective
      });
    }
  }

  rawFindings.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (rankDiff !== 0) {
      return rankDiff;
    }
    const codeDiff = compareUtf16(a.code, b.code);
    if (codeDiff !== 0) {
      return codeDiff;
    }
    const pathDiff = compareUtf16(a.path ?? "", b.path ?? "");
    if (pathDiff !== 0) {
      return pathDiff;
    }
    return compareUtf16(a.detail, b.detail);
  });

  let cappedRaw = rawFindings.slice(0, MAX_DRIFT_FINDINGS);
  if (rawFindings.length > MAX_DRIFT_FINDINGS) {
    const truncatedNotice = rawFindings.find((item) => item.code === "CHANGED_FILES_TRUNCATED");
    if (
      truncatedNotice !== undefined &&
      !cappedRaw.some((item) => item.code === "CHANGED_FILES_TRUNCATED")
    ) {
      cappedRaw = [...rawFindings.slice(0, MAX_DRIFT_FINDINGS - 1), truncatedNotice];
    }
  }
  const findings: DriftFinding[] = cappedRaw.map((item, idx) => ({
    id: `DRIFT-${String(idx + 1).padStart(3, "0")}`,
    severity: item.severity,
    code: item.code,
    ...(item.path !== undefined ? { path: item.path } : {}),
    detail: item.detail,
    remediation: item.remediation
  }));

  const fixDirectiveSeen = new Set<string>();
  const fixDirectives: string[] = [];
  for (const item of cappedRaw) {
    if (item.severity === "INFO") {
      continue;
    }
    const rawDirective =
      item.fixDirective ??
      `${item.path !== undefined ? `${item.path} ` : ""}[${item.code}] ${item.remediation}`;
    const cleanDirective = sanitizeExternalText(rawDirective, 400);
    if (cleanDirective.length > 0 && !fixDirectiveSeen.has(cleanDirective)) {
      fixDirectiveSeen.add(cleanDirective);
      fixDirectives.push(cleanDirective);
    }
  }

  const countCode = (code: DriftFindingCode): number =>
    findings.filter((f) => f.code === code).length;
  const countSeverity = (sev: DriftSeverity): number =>
    findings.filter((f) => f.severity === sev).length;

  const summary: DriftSummary = {
    filesChecked: checkedPathSet.size,
    outOfWhitelistCount: countCode("OUT_OF_WHITELIST_FILE"),
    missingExpectedCount: countCode("MISSING_EXPECTED_FILE"),
    sensitiveConfigCount: countCode("SENSITIVE_CONFIG_DRIFT"),
    stackDriftCount:
      countCode("UNVERIFIED_DEPENDENCY_ADDED") + countCode("LOCKED_VERSION_MISMATCH"),
    hygieneIssueCount:
      countCode("SHORTCUT_MARKER_DETECTED") + countCode("CREDENTIAL_LEAK_RISK"),
    craftIssueCount:
      countCode("DEAD_DEPENDENCY_UNIMPORTED") +
      countCode("MISSING_VISUAL_ASSETS") +
      countCode("SHALLOW_MILESTONE_STUB") +
      countCode("ANTI_SLOP_PARTICLE_CANVAS") +
      countCode("ANTI_SLOP_STATIC_UI"),
    securityIssueCount: countCode("OWASP_SECURITY_VIOLATION"),
    criticalCount: countSeverity("CRITICAL"),
    highCount: countSeverity("HIGH"),
    mediumCount: countSeverity("MEDIUM"),
    lowCount: countSeverity("LOW"),
    infoCount: countSeverity("INFO")
  };

  let verdict: DriftVerdict = "PASS";
  if (summary.criticalCount > 0 || summary.highCount > 0) {
    verdict = "FAIL";
  } else if (summary.mediumCount > 0 || summary.lowCount > 0) {
    verdict = "WARN";
  }

  const reportHash = sha256CanonicalJson({
    schemaVersion: 1,
    projectHandle: input.project.projectHandle,
    ...(selectedTask !== undefined ? { taskId: selectedTask.id } : {}),
    verdict,
    detectionMode,
    manifestHash: locked.manifestHash,
    blueprintHash: locked.blueprintHash,
    tasksHash: locked.tasksHash,
    workspaceHash,
    summary,
    findings,
    fixDirectives
  });

  const verifiedAt = (input.now ?? new Date()).toISOString();
  const reportMarkdown = renderDriftReportMarkdown({
    projectHandle: input.project.projectHandle,
    taskId: selectedTask?.id,
    verdict,
    detectionMode,
    manifestHash: locked.manifestHash,
    blueprintHash: locked.blueprintHash,
    tasksHash: locked.tasksHash,
    workspaceHash,
    reportHash,
    verifiedAt,
    summary,
    findings,
    fixDirectives
  });

  return DriftReportContractSchema.parse({
    schemaVersion: 1,
    projectHandle: input.project.projectHandle,
    ...(selectedTask !== undefined ? { taskId: selectedTask.id } : {}),
    verdict,
    detectionMode,
    manifestHash: locked.manifestHash,
    blueprintHash: locked.blueprintHash,
    tasksHash: locked.tasksHash,
    workspaceHash,
    reportHash,
    verifiedAt,
    summary,
    findings,
    fixDirectives,
    reportMarkdown
  });
}
