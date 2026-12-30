import { lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import type {
  BlueprintContract,
  DriftFindingCode,
  DriftSeverity,
  MicroTask,
  ProjectState
} from "./contracts.js";
import { sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";
import { isWithinRoot, readBoundedTextFile, type WorkspaceFsHooks } from "./workspace.js";
import { classifyCraftTier, isMultiMilestoneWebBuild, isWebUiProject } from "./web-craft.js";

export interface CraftSecurityFinding {
  readonly severity: DriftSeverity;
  readonly code: DriftFindingCode;
  readonly path?: string | undefined;
  readonly line?: number | undefined;
  readonly detail: string;
  readonly remediation: string;
  readonly fixDirective: string;
}

export interface CraftSecurityGateResult {
  readonly highCraftLocked: boolean;
  readonly securityLocked: boolean;
  readonly requireVisualAssets: boolean;
  readonly checkedPaths: readonly string[];
  readonly findings: readonly CraftSecurityFinding[];
}

export interface CraftSecurityGateInput {
  readonly project: ProjectState;
  readonly blueprint: BlueprintContract;
  readonly tasks: readonly MicroTask[];
  readonly selectedTask?: MicroTask | undefined;
  readonly canonicalRoot: string;
  readonly changedFiles: readonly string[];
  readonly fsHooks?: WorkspaceFsHooks | undefined;
}

const MAX_SCANNED_SOURCE_FILES = 500;
const MAX_SCANNED_ASSET_FILES = 500;

const IGNORED_SCAN_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".astro",
  "build",
  "out",
  "coverage",
  "target",
  "__pycache__",
  ".venv"
]);

const SOURCE_CODE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
  ".vue",
  ".svelte",
  ".astro"
]);

const STYLE_AND_MARKUP_EXTS = new Set([".css", ".scss", ".html", ".htm"]);

const VISUAL_ASSET_EXTS = new Set([".svg", ".json", ".webp", ".png", ".jpg", ".jpeg", ".avif"]);

const TRACKED_MOTION_PACKAGES = new Set([
  "gsap",
  "lenis",
  "motion",
  "framer-motion",
  "lottie-web",
  "@lottiefiles/dotlottie-react",
  "animejs",
  "three",
  "@react-three/fiber"
]);

const TRACKED_SECURITY_PACKAGES = new Set([
  "zod",
  "valibot",
  "yup",
  "joi",
  "dompurify",
  "isomorphic-dompurify",
  "sanitize-html",
  "helmet",
  "@upstash/ratelimit"
]);

const BANNED_PARTICLE_PACKAGES = new Set([
  "tsparticles",
  "particles.js",
  "react-tsparticles"
]);

const REQUIRED_SECURITY_HEADERS = [
  "Content-Security-Policy",
  "X-Content-Type-Options",
  "Referrer-Policy"
] as const;

const ENTRY_BASENAME_RE = /^(?:page|layout|route|template|error|loading|middleware|proxy|main|index|app|server)\.(?:[cm]?[jt]sx?)$/i;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__)\/|(?:\.test|\.spec|\.stories)\.(?:[cm]?[jt]sx?)$|^(?:vitest|jest)\.config\./i;

interface ScannedFile {
  readonly relPath: string;
  readonly ext: string;
  readonly content: string;
  readonly isTest: boolean;
}

interface ScannedAsset {
  readonly relPath: string;
  readonly ext: string;
  readonly sizeBytes: number;
  readonly textContent: string | null;
}

interface ImportedSpecifier {
  readonly specifier: string;
  readonly line: number;
  readonly isTypeOnly: boolean;
}

interface FileImportNode {
  readonly relPath: string;
  readonly runtimePackages: ReadonlyMap<string, number>;
  readonly allPackages: ReadonlyMap<string, number>;
  readonly localDeps: ReadonlySet<string>;
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, content.length);
  for (let i = 0; i < limit; i += 1) {
    if (content.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function isWordBoundaryChar(ch: string | undefined): boolean {
  if (ch === undefined) {
    return true;
  }
  return !/[A-Za-z0-9_$]/.test(ch);
}

/**
 * Strips JS/TS comments while preserving string literals and exact line numbers.
 */
export function stripJsCommentsPreservingLines(content: string): string {
  const out: string[] = [];
  const len = content.length;
  let i = 0;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < len) {
        const c = content[i];
        if (c === undefined) {
          break;
        }
        out.push(c);
        if (c === "\\") {
          if (i + 1 < len) {
            out.push(content[i + 1] ?? "");
            i += 2;
            continue;
          }
        } else if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < len && content[i] !== "\n") {
        out.push(content[i] === "\r" ? "\r" : " ");
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < len) {
        if (content[i] === "*" && content[i + 1] === "/") {
          out.push("  ");
          i += 2;
          break;
        }
        out.push(content[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    out.push(ch ?? "");
    i += 1;
  }

  return out.join("");
}

/**
 * Strips both string literals and JS/TS comments while preserving exact line numbers.
 */
export function stripJsStringsAndCommentsPreservingLines(content: string): string {
  const out: string[] = [];
  const len = content.length;
  let i = 0;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out.push(" ");
      i += 1;
      while (i < len) {
        const c = content[i];
        if (c === undefined) {
          break;
        }
        if (c === "\\") {
          out.push(" ");
          if (i + 1 < len) {
            out.push(content[i + 1] === "\n" ? "\n" : " ");
            i += 2;
            continue;
          }
        } else if (c === quote) {
          out.push(" ");
          i += 1;
          break;
        } else {
          out.push(c === "\n" ? "\n" : " ");
        }
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < len && content[i] !== "\n") {
        out.push(content[i] === "\r" ? "\r" : " ");
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < len) {
        if (content[i] === "*" && content[i + 1] === "/") {
          out.push("  ");
          i += 2;
          break;
        }
        out.push(content[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    out.push(ch ?? "");
    i += 1;
  }

  return out.join("");
}

function readStringLiteralAt(
  source: string,
  startIdx: number
): { readonly value: string; readonly endIdx: number } | null {
  const quote = source[startIdx];
  if (quote !== "'" && quote !== '"') {
    return null;
  }
  let i = startIdx + 1;
  let value = "";
  while (i < source.length) {
    const ch = source[i];
    if (ch === undefined) {
      return null;
    }
    if (ch === "\\") {
      if (i + 1 < source.length) {
        value += source[i + 1] ?? "";
        i += 2;
        continue;
      }
      return null;
    }
    if (ch === quote) {
      return { value, endIdx: i + 1 };
    }
    if (ch === "\n" || ch === "\r") {
      return null;
    }
    value += ch;
    i += 1;
  }
  return null;
}

function skipWhitespace(source: string, idx: number): number {
  let pos = idx;
  while (pos < source.length && /\s/.test(source[pos] ?? "")) {
    pos += 1;
  }
  return pos;
}

function isAllTypeNamedSpecifiers(clauseText: string): boolean {
  const openBrace = clauseText.indexOf("{");
  const closeBrace = clauseText.lastIndexOf("}");
  if (openBrace === -1 || closeBrace === -1 || closeBrace <= openBrace) {
    return false;
  }
  const beforeBrace = clauseText.slice(0, openBrace).trim();
  if (beforeBrace.length > 0) {
    return false;
  }
  const inside = clauseText.slice(openBrace + 1, closeBrace).trim();
  if (inside.length === 0) {
    return true;
  }
  const items = inside
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return items.length > 0 && items.every((item) => /^type\s+[A-Za-z_$]/.test(item));
}

function isTypeOnlyHeader(header: string): boolean {
  const trimmed = header.trim();
  if (/^type\s+(?:\*|\{|[A-Za-z_$])/.test(trimmed)) {
    return true;
  }
  return isAllTypeNamedSpecifiers(trimmed);
}

/**
 * Deterministically parses ESM/TS static imports, re-exports, dynamic import(), and require()
 * from JS/TS source without external parser dependencies, distinguishing type-only imports.
 */
export function extractModuleImports(rawContent: string): ImportedSpecifier[] {
  const source = stripJsCommentsPreservingLines(rawContent);
  const results: ImportedSpecifier[] = [];
  const len = source.length;
  let i = 0;

  while (i < len) {
    const ch = source[i];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      while (i < len) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    const prev = i > 0 ? source[i - 1] : undefined;
    if (
      source.startsWith("require", i) &&
      isWordBoundaryChar(prev) &&
      prev !== "." &&
      isWordBoundaryChar(source[i + 7])
    ) {
      const parenIdx = skipWhitespace(source, i + 7);
      if (source[parenIdx] === "(") {
        const argStart = skipWhitespace(source, parenIdx + 1);
        const lit = readStringLiteralAt(source, argStart);
        if (lit !== null) {
          const afterLit = skipWhitespace(source, lit.endIdx);
          if (source[afterLit] === ")" || source[afterLit] === ",") {
            results.push({
              specifier: lit.value.trim(),
              line: lineNumberAt(source, i),
              isTypeOnly: false
            });
            i = lit.endIdx;
            continue;
          }
        }
      }
      i += 7;
      continue;
    }

    const isImportKw =
      source.startsWith("import", i) &&
      isWordBoundaryChar(prev) &&
      prev !== "." &&
      isWordBoundaryChar(source[i + 6]);
    const isExportKw =
      !isImportKw &&
      source.startsWith("export", i) &&
      isWordBoundaryChar(prev) &&
      prev !== "." &&
      isWordBoundaryChar(source[i + 6]);

    if (!isImportKw && !isExportKw) {
      i += 1;
      continue;
    }

    const kwLine = lineNumberAt(source, i);
    const afterKw = skipWhitespace(source, i + 6);

    if (isImportKw && source[afterKw] === "(") {
      const argStart = skipWhitespace(source, afterKw + 1);
      const lit = readStringLiteralAt(source, argStart);
      if (lit !== null) {
        const afterLit = skipWhitespace(source, lit.endIdx);
        if (source[afterLit] === ")" || source[afterLit] === ",") {
          results.push({
            specifier: lit.value.trim(),
            line: kwLine,
            isTypeOnly: false
          });
          i = lit.endIdx;
          continue;
        }
      }
      i = afterKw + 1;
      continue;
    }

    if (isImportKw && (source[afterKw] === "'" || source[afterKw] === '"')) {
      const lit = readStringLiteralAt(source, afterKw);
      if (lit !== null) {
        results.push({
          specifier: lit.value.trim(),
          line: kwLine,
          isTypeOnly: false
        });
        i = lit.endIdx;
        continue;
      }
    }

    // Scan import/export ... from "..." across braces/newlines safely
    let scan = afterKw;
    let braceDepth = 0;
    let foundFromLit: { readonly value: string; readonly endIdx: number; readonly header: string } | null = null;
    while (scan < len) {
      const sc = source[scan];
      if (sc === "'" || sc === '"' || sc === "`") {
        const q = sc;
        scan += 1;
        while (scan < len) {
          if (source[scan] === "\\") {
            scan += 2;
            continue;
          }
          if (source[scan] === q) {
            scan += 1;
            break;
          }
          scan += 1;
        }
        continue;
      }
      if (sc === "{") {
        braceDepth += 1;
        scan += 1;
        continue;
      }
      if (sc === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        scan += 1;
        continue;
      }
      if (braceDepth === 0 && (sc === ";" || sc === "=" || sc === "(")) {
        break;
      }
      if (
        braceDepth === 0 &&
        source.startsWith("from", scan) &&
        isWordBoundaryChar(scan > 0 ? source[scan - 1] : undefined) &&
        isWordBoundaryChar(source[scan + 4])
      ) {
        const specStart = skipWhitespace(source, scan + 4);
        const lit = readStringLiteralAt(source, specStart);
        if (lit !== null) {
          foundFromLit = {
            value: lit.value.trim(),
            endIdx: lit.endIdx,
            header: source.slice(afterKw, scan)
          };
        }
        break;
      }
      if (braceDepth === 0 && sc === "\n") {
        const nextTokenIdx = skipWhitespace(source, scan + 1);
        const nextIsFrom =
          source.startsWith("from", nextTokenIdx) &&
          isWordBoundaryChar(source[nextTokenIdx + 4]);
        if (!nextIsFrom) {
          const prevSlice = source.slice(afterKw, scan).trim();
          if (prevSlice.length > 0 && !prevSlice.endsWith(",")) {
            break;
          }
        }
      }
      scan += 1;
    }

    if (foundFromLit !== null) {
      results.push({
        specifier: foundFromLit.value,
        line: kwLine,
        isTypeOnly: isTypeOnlyHeader(foundFromLit.header)
      });
      i = foundFromLit.endIdx;
      continue;
    }

    i = afterKw;
  }

  return results;
}

function normalizeExternalPackageName(specifier: string): string | null {
  const clean = specifier.split(/[?#]/)[0]?.trim() ?? "";
  if (
    clean.length === 0 ||
    clean.startsWith(".") ||
    clean.startsWith("/") ||
    clean.startsWith("@/") ||
    clean.startsWith("~/") ||
    clean.startsWith("node:") ||
    clean.startsWith("http:") ||
    clean.startsWith("https:")
  ) {
    return null;
  }
  if (clean.startsWith("@")) {
    const parts = clean.split("/");
    if (parts.length >= 2 && parts[0] !== undefined && parts[1] !== undefined) {
      return `${parts[0]}/${parts[1]}`.toLowerCase();
    }
    return null;
  }
  const first = clean.split("/")[0];
  return first !== undefined && first.length > 0 ? first.toLowerCase() : null;
}

function isLocalImportSpecifier(specifier: string): boolean {
  const clean = specifier.split(/[?#]/)[0]?.trim() ?? "";
  return (
    clean.startsWith("./") ||
    clean.startsWith("../") ||
    clean.startsWith("@/") ||
    clean.startsWith("~/")
  );
}

function readContainedFile(
  canonicalRoot: string,
  relPath: string,
  fsHooks?: WorkspaceFsHooks
): { readonly exists: boolean; readonly escaped: boolean; readonly content: string | null } {
  const lstatFn = fsHooks?.lstat ?? lstatSync;
  const realpathFn = fsHooks?.realpath ?? realpathSync.native;
  const absPath = path.resolve(canonicalRoot, ...relPath.split("/"));
  if (!isWithinRoot(canonicalRoot, absPath)) {
    return { exists: true, escaped: true, content: null };
  }
  try {
    const stats = lstatFn(absPath);
    const resolved = realpathFn(absPath);
    if (!isWithinRoot(canonicalRoot, resolved)) {
      return { exists: true, escaped: true, content: null };
    }
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return { exists: true, escaped: false, content: null };
    }
    return { exists: true, escaped: false, content: readBoundedTextFile(resolved) };
  } catch (err: unknown) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? String((err as { readonly code?: unknown }).code)
        : "";
    if (code === "ENOENT") {
      return { exists: false, escaped: false, content: null };
    }
    process.stderr.write(
      `[static-craft-security-gate] Unable to read ${relPath}: ${stripFilesystemPaths(String(err))}\n`
    );
    return { exists: false, escaped: false, content: null };
  }
}

function scanWorkspaceTree(
  canonicalRoot: string,
  fsHooks?: WorkspaceFsHooks
): {
  readonly sourceFiles: ScannedFile[];
  readonly publicAssets: ScannedAsset[];
  readonly configFiles: ScannedFile[];
  readonly escapedPaths: string[];
} {
  const lstatFn = fsHooks?.lstat ?? lstatSync;
  const realpathFn = fsHooks?.realpath ?? realpathSync.native;
  const sourceFiles: ScannedFile[] = [];
  const publicAssets: ScannedAsset[] = [];
  const configFiles: ScannedFile[] = [];
  const escapedPaths: string[] = [];

  const queue: string[] = [canonicalRoot];
  let qIdx = 0;

  while (qIdx < queue.length) {
    const currentDir = queue[qIdx];
    qIdx += 1;
    if (currentDir === undefined) {
      continue;
    }

    let entries;
    try {
      entries = readdirSync(currentDir, { withFileTypes: true });
    } catch (err: unknown) {
      process.stderr.write(
        `[static-craft-security-gate] Unable to read directory: ${stripFilesystemPaths(String(err))}\n`
      );
      continue;
    }

    entries.sort((a, b) => compareUtf16(a.name, b.name));

    for (const entry of entries) {
      if (IGNORED_SCAN_DIRS.has(entry.name)) {
        continue;
      }

      const absEntry = path.join(currentDir, entry.name);
      const relPath = path.relative(canonicalRoot, absEntry).replaceAll("\\", "/");

      let isSymlink = entry.isSymbolicLink();
      if (!isSymlink) {
        try {
          isSymlink = lstatFn(absEntry).isSymbolicLink();
        } catch (err: unknown) {
          process.stderr.write(
            `[static-craft-security-gate] Unable to stat ${relPath}: ${stripFilesystemPaths(String(err))}\n`
          );
          continue;
        }
      }

      if (isSymlink) {
        try {
          const resolved = realpathFn(absEntry);
          if (!isWithinRoot(canonicalRoot, resolved)) {
            escapedPaths.push(relPath);
          }
        } catch (err: unknown) {
          process.stderr.write(
            `[static-craft-security-gate] Symlink resolution failed for ${relPath}: ${stripFilesystemPaths(String(err))}\n`
          );
          escapedPaths.push(relPath);
        }
        continue;
      }

      if (entry.isDirectory()) {
        queue.push(absEntry);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      const lowerRel = relPath.toLowerCase();
      const ext = path.posix.extname(lowerRel);

      if (lowerRel.startsWith("public/") || lowerRel.startsWith("src/assets/") || lowerRel.startsWith("assets/")) {
        if (VISUAL_ASSET_EXTS.has(ext) && publicAssets.length < MAX_SCANNED_ASSET_FILES) {
          try {
            const st = statSync(absEntry);
            const textContent =
              ext === ".svg" || ext === ".json" ? readBoundedTextFile(absEntry) : null;
            publicAssets.push({
              relPath,
              ext,
              sizeBytes: st.size,
              textContent
            });
          } catch (err: unknown) {
            process.stderr.write(
              `[static-craft-security-gate] Unable to stat asset ${relPath}: ${stripFilesystemPaths(String(err))}\n`
            );
          }
        }
      }

      const isEnvOrConfig =
        entry.name === ".env" ||
        entry.name.startsWith(".env.") ||
        entry.name === "_headers" ||
        entry.name === "vercel.json" ||
        entry.name === "netlify.toml" ||
        /^(?:next|vite|nuxt|astro|svelte)\.config\.(?:[cm]?[jt]s|mjs)$/i.test(entry.name) ||
        /^(?:middleware|proxy)\.(?:[cm]?[jt]sx?)$/i.test(entry.name) ||
        entry.name === "index.html";

      if (isEnvOrConfig && configFiles.length < MAX_SCANNED_SOURCE_FILES) {
        const content = readBoundedTextFile(absEntry);
        if (content !== null && !content.includes("\0")) {
          configFiles.push({
            relPath,
            ext,
            content,
            isTest: false
          });
        }
      }

      const isSourceOrMarkup = SOURCE_CODE_EXTS.has(ext) || STYLE_AND_MARKUP_EXTS.has(ext);
      if (isSourceOrMarkup && sourceFiles.length < MAX_SCANNED_SOURCE_FILES) {
        const content = readBoundedTextFile(absEntry);
        if (content !== null && !content.includes("\0")) {
          sourceFiles.push({
            relPath,
            ext,
            content,
            isTest: TEST_FILE_RE.test(lowerRel)
          });
        }
      }
    }
  }

  return { sourceFiles, publicAssets, configFiles, escapedPaths };
}

function readOptionalWorkspaceDoc(
  canonicalRoot: string,
  candidates: readonly string[],
  fsHooks?: WorkspaceFsHooks
): string | null {
  for (const name of candidates) {
    const res = readContainedFile(canonicalRoot, name, fsHooks);
    if (res.exists && !res.escaped && res.content !== null) {
      return res.content;
    }
  }
  return null;
}

function resolveCraftAndSecurityPolicy(params: {
  readonly project: ProjectState;
  readonly blueprint: BlueprintContract;
  readonly canonicalRoot: string;
  readonly fsHooks?: WorkspaceFsHooks | undefined;
}): {
  readonly highCraftLocked: boolean;
  readonly securityLocked: boolean;
  readonly requireVisualAssets: boolean;
  readonly diskTasksMarkdown: string | null;
} {
  const { project, blueprint, canonicalRoot, fsHooks } = params;
  const isWebUi = isWebUiProject(project, { categories: blueprint.categories });

  const diskConstitution = readOptionalWorkspaceDoc(
    canonicalRoot,
    ["CONSTITUTION.md", "constitution.md"],
    fsHooks
  );
  const diskSpec = readOptionalWorkspaceDoc(canonicalRoot, ["SPEC.md", "spec.md"], fsHooks);
  const diskTasksMarkdown = readOptionalWorkspaceDoc(
    canonicalRoot,
    ["TASKS.md", "tasks.md"],
    fsHooks
  );

  const normalizedDiskConst =
    diskConstitution !== null ? diskConstitution.replace(/\s+/g, " ").trim() : null;
  const normalizedBpConst = blueprint.constitutionMarkdown.replace(/\s+/g, " ").trim();
  const hasCustomDiskSecurityLock =
    normalizedDiskConst !== null &&
    normalizedDiskConst !== normalizedBpConst &&
    /\b(?:OWASP|Content-Security-Policy|X-Content-Type-Options|Referrer-Policy)\b/i.test(
      normalizedDiskConst
    );

  if (isWebUi) {
    const craftTier = classifyCraftTier(project, { blueprint, diskConstitution });
    if (craftTier === "high-craft") {
      return {
        highCraftLocked: true,
        securityLocked: true,
        requireVisualAssets: true,
        diskTasksMarkdown
      };
    }
    if (craftTier === "functional") {
      return {
        highCraftLocked: false,
        securityLocked: true,
        requireVisualAssets:
          blueprint.visualAssetPlan !== undefined && blueprint.visualAssetPlan.length > 0,
        diskTasksMarkdown
      };
    }
    return {
      highCraftLocked: false,
      securityLocked:
        hasCustomDiskSecurityLock ||
        project.interrogate?.highCraftSecurityDefaultsLocked === true,
      requireVisualAssets: false,
      diskTasksMarkdown
    };
  }

  const highCraftLocked =
    blueprint.visualArchetype !== undefined ||
    (blueprint.motionChoreography !== undefined && blueprint.motionChoreography.length > 0) ||
    (blueprint.visualAssetPlan !== undefined && blueprint.visualAssetPlan.length > 0) ||
    project.interrogate?.highCraftSecurityDefaultsLocked === true ||
    project.interrogate?.visualArchetype !== undefined ||
    isMultiMilestoneWebBuild(project, blueprint) ||
    (diskConstitution !== null &&
      /\b(?:Visual Archetype|Motion Choreography|High[- ]Craft|2D floating-dot particle loops)\b/i.test(
        diskConstitution
      ));

  const securityLocked =
    (blueprint.owaspSecurityChecklist !== undefined &&
      blueprint.owaspSecurityChecklist.length > 0) ||
    project.interrogate?.highCraftSecurityDefaultsLocked === true ||
    blueprint.constitutionPrinciples.some((p) =>
      /\b(?:OWASP|Content-Security-Policy|X-Content-Type-Options|Referrer-Policy)\b/i.test(p)
    ) ||
    hasCustomDiskSecurityLock;

  const requireVisualAssets =
    (blueprint.visualAssetPlan !== undefined && blueprint.visualAssetPlan.length > 0) ||
    highCraftLocked ||
    (diskSpec !== null && /(?:public\/\s*Visual Asset Plan|Visual Asset Plan)/i.test(diskSpec));

  return { highCraftLocked, securityLocked, requireVisualAssets, diskTasksMarkdown };
}

function resolveLocalModulePath(
  fromRelPath: string,
  specifier: string,
  knownFileSet: ReadonlySet<string>,
  aliasTargets: ReadonlyArray<{ readonly prefix: string; readonly targetBase: string }>
): string | null {
  const clean = specifier.split(/[?#]/)[0]?.trim() ?? "";
  if (clean.length === 0) {
    return null;
  }

  let candidateBase: string | null = null;
  if (clean.startsWith("./") || clean.startsWith("../")) {
    const fromDir = path.posix.dirname(fromRelPath);
    candidateBase = path.posix.normalize(
      fromDir === "." ? clean : `${fromDir}/${clean}`
    );
  } else {
    for (const alias of aliasTargets) {
      if (clean.startsWith(alias.prefix)) {
        const rest = clean.slice(alias.prefix.length);
        candidateBase = path.posix.normalize(
          alias.targetBase === "" ? rest : `${alias.targetBase}/${rest}`
        );
        break;
      }
    }
    if (candidateBase === null && (clean.startsWith("@/") || clean.startsWith("~/"))) {
      const rest = clean.slice(2);
      const srcCandidate = `src/${rest}`;
      if (
        knownFileSet.has(srcCandidate) ||
        [".ts", ".tsx", ".js", ".jsx", ".mjs", ".css"].some((ext) =>
          knownFileSet.has(`${srcCandidate}${ext}`)
        ) ||
        ["/index.ts", "/index.tsx", "/index.js", "/index.jsx"].some((idx) =>
          knownFileSet.has(`${srcCandidate}${idx}`)
        )
      ) {
        candidateBase = srcCandidate;
      } else {
        candidateBase = rest;
      }
    }
  }

  if (candidateBase === null || candidateBase.startsWith("..")) {
    return null;
  }

  const candidates = [candidateBase];
  if (!/\.[a-z0-9]+$/i.test(candidateBase)) {
    for (const ext of [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css"]) {
      candidates.push(`${candidateBase}${ext}`);
    }
    for (const idx of ["/index.ts", "/index.tsx", "/index.js", "/index.jsx"]) {
      candidates.push(`${candidateBase}${idx}`);
    }
  } else if (candidateBase.endsWith(".js") || candidateBase.endsWith(".jsx")) {
    const stem = candidateBase.replace(/\.jsx?$/, "");
    candidates.push(`${stem}.ts`, `${stem}.tsx`);
  }

  for (const cand of candidates) {
    if (knownFileSet.has(cand)) {
      return cand;
    }
  }
  return null;
}

function readTsConfigAliases(
  canonicalRoot: string,
  fsHooks?: WorkspaceFsHooks
): Array<{ readonly prefix: string; readonly targetBase: string }> {
  const res = readContainedFile(canonicalRoot, "tsconfig.json", fsHooks);
  if (!res.exists || res.escaped || res.content === null) {
    return [];
  }
  try {
    const stripped = stripJsCommentsPreservingLines(res.content);
    const parsed: unknown = JSON.parse(stripped);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return [];
    }
    const comp = (parsed as Record<string, unknown>)["compilerOptions"];
    if (typeof comp !== "object" || comp === null || Array.isArray(comp)) {
      return [];
    }
    const pathsObj = (comp as Record<string, unknown>)["paths"];
    if (typeof pathsObj !== "object" || pathsObj === null || Array.isArray(pathsObj)) {
      return [];
    }
    const aliases: Array<{ readonly prefix: string; readonly targetBase: string }> = [];
    for (const [rawKey, rawTargets] of Object.entries(pathsObj as Record<string, unknown>)) {
      if (!Array.isArray(rawTargets) || typeof rawTargets[0] !== "string") {
        continue;
      }
      const keyPrefix = rawKey.endsWith("/*") ? rawKey.slice(0, -1) : rawKey;
      const targetRaw = rawTargets[0].replace(/^\.\//, "");
      const targetBase = (targetRaw.endsWith("/*") ? targetRaw.slice(0, -2) : targetRaw).replace(
        /\/+$/,
        ""
      );
      aliases.push({ prefix: keyPrefix, targetBase });
    }
    return aliases;
  } catch (err: unknown) {
    process.stderr.write(
      `[static-craft-security-gate] Skipping non-JSON tsconfig.json: ${stripFilesystemPaths(String(err))}\n`
    );
    return [];
  }
}

function buildImportGraph(params: {
  readonly nonTestFiles: readonly ScannedFile[];
  readonly canonicalRoot: string;
  readonly fsHooks?: WorkspaceFsHooks | undefined;
}): {
  readonly nodes: ReadonlyMap<string, FileImportNode>;
  readonly entryPoints: readonly string[];
  readonly reachableFiles: ReadonlySet<string>;
} {
  const knownFileSet = new Set(params.nonTestFiles.map((f) => f.relPath));
  const aliasTargets = readTsConfigAliases(params.canonicalRoot, params.fsHooks);
  const nodes = new Map<string, FileImportNode>();
  const entryPoints: string[] = [];

  for (const file of params.nonTestFiles) {
    const runtimePackages = new Map<string, number>();
    const allPackages = new Map<string, number>();
    const localDeps = new Set<string>();

    if (SOURCE_CODE_EXTS.has(file.ext)) {
      const specs = extractModuleImports(file.content);
      for (const spec of specs) {
        if (isLocalImportSpecifier(spec.specifier)) {
          const resolved = resolveLocalModulePath(
            file.relPath,
            spec.specifier,
            knownFileSet,
            aliasTargets
          );
          if (resolved !== null) {
            localDeps.add(resolved);
          }
        } else {
          const pkgName = normalizeExternalPackageName(spec.specifier);
          if (pkgName !== null) {
            if (!allPackages.has(pkgName)) {
              allPackages.set(pkgName, spec.line);
            }
            if (!spec.isTypeOnly && !runtimePackages.has(pkgName)) {
              runtimePackages.set(pkgName, spec.line);
            }
          }
        }
      }

      const base = path.posix.basename(file.relPath);
      if (
        ENTRY_BASENAME_RE.test(base) ||
        /(?:^|\/)pages\/.*\.(?:[cm]?[jt]sx?)$/i.test(file.relPath)
      ) {
        entryPoints.push(file.relPath);
      }
    } else if (file.ext === ".html" || file.ext === ".htm") {
      entryPoints.push(file.relPath);
      const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
      let m = scriptSrcRe.exec(file.content);
      while (m !== null) {
        if (m[1] !== undefined) {
          const rawSrc = m[1].startsWith("/") ? `.${m[1]}` : m[1];
          const resolved = resolveLocalModulePath(file.relPath, rawSrc, knownFileSet, aliasTargets);
          if (resolved !== null) {
            localDeps.add(resolved);
          }
        }
        m = scriptSrcRe.exec(file.content);
      }
    }

    nodes.set(file.relPath, {
      relPath: file.relPath,
      runtimePackages,
      allPackages,
      localDeps
    });
  }

  const reachableFiles = new Set<string>();
  const bfsQueue = [...entryPoints];
  for (const ep of entryPoints) {
    reachableFiles.add(ep);
  }
  let idx = 0;
  while (idx < bfsQueue.length) {
    const current = bfsQueue[idx];
    idx += 1;
    if (current === undefined) {
      continue;
    }
    const node = nodes.get(current);
    if (node === undefined) {
      continue;
    }
    for (const dep of node.localDeps) {
      if (!reachableFiles.has(dep)) {
        reachableFiles.add(dep);
        bfsQueue.push(dep);
      }
    }
  }

  return { nodes, entryPoints, reachableFiles };
}

function findPackageJsonDependencyLine(pkgContent: string, depName: string): number {
  const escaped = depName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const depRegex = new RegExp(`"${escaped}"\\s*:`);
  const lines = pkgContent.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (depRegex.test(lines[i] ?? "")) {
      return i + 1;
    }
  }
  return 1;
}

function extractPackageJsonTrackedDeps(pkgContent: string): Array<{
  readonly name: string;
  readonly line: number;
}> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(pkgContent);
  } catch (err: unknown) {
    process.stderr.write(
      `[static-craft-security-gate] Skipping malformed package.json: ${stripFilesystemPaths(String(err))}\n`
    );
    return [];
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return [];
  }
  const rec = parsed as Record<string, unknown>;
  const found = new Map<string, number>();
  for (const sectionName of ["dependencies", "optionalDependencies", "peerDependencies"] as const) {
    const section = rec[sectionName];
    if (typeof section !== "object" || section === null || Array.isArray(section)) {
      continue;
    }
    for (const rawName of Object.keys(section as Record<string, unknown>).sort(compareUtf16)) {
      const lower = rawName.trim().toLowerCase();
      if (!found.has(lower)) {
        found.set(lower, findPackageJsonDependencyLine(pkgContent, rawName));
      }
    }
  }
  return Array.from(found.entries()).map(([name, line]) => ({ name, line }));
}

function isSubstantiveSourceFile(file: ScannedFile): boolean {
  if (file.ext === ".css" || file.ext === ".scss") {
    const nonEmptyLines = file.content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("/*") && !l.startsWith("*"));
    return nonEmptyLines.length >= 3 && file.content.includes("{") && file.content.includes("}");
  }

  const stripped = stripJsStringsAndCommentsPreservingLines(file.content);
  const nonEmptyCodeLines = stripped
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const compactChars = stripped.replace(/\s+/g, "");
  return nonEmptyCodeLines.length >= 3 && compactChars.length >= 40;
}

function parseDiskTasksWhitelists(tasksMarkdown: string): Array<{
  readonly taskId: string;
  readonly files: readonly string[];
}> {
  const results: Array<{ readonly taskId: string; readonly files: readonly string[] }> = [];
  let currentId: string | null = null;
  for (const line of tasksMarkdown.split(/\r?\n/)) {
    const taskMatch = /\*\*(TASK-\d{3})\*\*/.exec(line);
    if (taskMatch?.[1] !== undefined) {
      currentId = taskMatch[1];
      continue;
    }
    if (currentId !== null && /File Whitelist:/i.test(line)) {
      const files: string[] = [];
      const backtickRe = /`([^`]+)`/g;
      let m = backtickRe.exec(line);
      while (m !== null) {
        if (m[1] !== undefined && m[1].trim().length > 0) {
          files.push(m[1].trim());
        }
        m = backtickRe.exec(line);
      }
      if (files.length > 0) {
        results.push({ taskId: currentId, files });
      }
      currentId = null;
    }
  }
  return results;
}

function hasValidVisualAssetContent(asset: ScannedAsset): boolean {
  if (asset.sizeBytes <= 0) {
    return false;
  }
  if (asset.ext === ".svg") {
    const text = asset.textContent ?? "";
    return /<svg\b/i.test(text) && (text.includes("</svg>") || text.includes("/>"));
  }
  if (asset.ext === ".json") {
    if (asset.textContent === null) {
      return false;
    }
    try {
      const parsed: unknown = JSON.parse(asset.textContent);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return false;
      }
      return Object.keys(parsed as Record<string, unknown>).length > 0;
    } catch (err: unknown) {
      process.stderr.write(
        `[static-craft-security-gate] Invalid JSON visual asset ${asset.relPath}: ${stripFilesystemPaths(String(err))}\n`
      );
      return false;
    }
  }
  return true;
}

function checkDependencyImportParity(params: {
  readonly canonicalRoot: string;
  readonly blueprint: BlueprintContract;
  readonly highCraftLocked: boolean;
  readonly securityLocked: boolean;
  readonly importGraph: ReturnType<typeof buildImportGraph>;
  readonly nonTestSourceFiles: readonly ScannedFile[];
  readonly fsHooks?: WorkspaceFsHooks | undefined;
  readonly pushFinding: (f: CraftSecurityFinding) => void;
  readonly addChecked: (p: string) => void;
}): void {
  const pkgRes = readContainedFile(params.canonicalRoot, "package.json", params.fsHooks);
  if (!pkgRes.exists || pkgRes.escaped || pkgRes.content === null) {
    return;
  }
  params.addChecked("package.json");
  const pkgDeps = extractPackageJsonTrackedDeps(pkgRes.content);
  if (pkgDeps.length === 0) {
    return;
  }

  const stackNames = new Set(params.blueprint.stackLock.map((s) => s.name.trim().toLowerCase()));
  const choreographyMechanisms = new Set(
    (params.blueprint.motionChoreography ?? []).map((m) => m.mechanism.toLowerCase())
  );

  const srcNodes = Array.from(params.importGraph.nodes.values()).filter((n) =>
    n.relPath.startsWith("src/") ||
    n.relPath.startsWith("app/") ||
    n.relPath.startsWith("pages/") ||
    n.relPath.startsWith("components/") ||
    n.relPath.startsWith("lib/")
  );
  const useReachability = params.importGraph.entryPoints.length > 0;

  for (const dep of pkgDeps) {
    const isTrackedMotion = params.highCraftLocked && TRACKED_MOTION_PACKAGES.has(dep.name);
    const isTrackedSecurity = params.securityLocked && TRACKED_SECURITY_PACKAGES.has(dep.name);
    const isLockedSpecial =
      stackNames.has(dep.name) &&
      (TRACKED_MOTION_PACKAGES.has(dep.name) ||
        TRACKED_SECURITY_PACKAGES.has(dep.name) ||
        choreographyMechanisms.has(dep.name));

    if (!isTrackedMotion && !isTrackedSecurity && !isLockedSpecial) {
      continue;
    }

    const importingNodes = srcNodes.filter((n) => n.runtimePackages.has(dep.name));
    if (importingNodes.length === 0) {
      const typeOnlyNodes = srcNodes.filter((n) => n.allPackages.has(dep.name));
      const extraHint =
        typeOnlyNodes.length > 0
          ? ` (found only erased type-only imports in ${typeOnlyNodes[0]?.relPath})`
          : "";
      params.pushFinding({
        severity: "HIGH",
        code: "DEAD_DEPENDENCY_UNIMPORTED",
        path: "package.json",
        line: dep.line,
        detail: `package.json:${dep.line}: Dependency "${dep.name}" is declared in package.json but has zero runtime imports in src/${extraHint}.`,
        remediation: `Import and wire "${dep.name}" in your src/ implementation or remove the dead entry from package.json.`,
        fixDirective: `package.json:${dep.line} [DEAD_DEPENDENCY_UNIMPORTED] Package "${dep.name}" is declared in package.json without any runtime import in src/; wire "${dep.name}" into src/ or remove it.`
      });
      continue;
    }

    if (useReachability) {
      const reachableImporters = importingNodes.filter((n) =>
        params.importGraph.reachableFiles.has(n.relPath)
      );
      if (reachableImporters.length === 0 && params.nonTestSourceFiles.length > 0) {
        const orphan = importingNodes[0];
        params.pushFinding({
          severity: "HIGH",
          code: "DEAD_DEPENDENCY_UNIMPORTED",
          path: "package.json",
          line: dep.line,
          detail: `package.json:${dep.line}: Dependency "${dep.name}" is only imported in unreachable orphan module "${orphan?.relPath ?? "src/"}" and is not wired into any app entry point.`,
          remediation: `Import "${orphan?.relPath ?? dep.name}" from your active page/layout/entry module so "${dep.name}" executes at runtime.`,
          fixDirective: `package.json:${dep.line} [DEAD_DEPENDENCY_UNIMPORTED] Wire "${dep.name}" (currently isolated in ${orphan?.relPath ?? "src/"}) into an active entry point (e.g. src/app/page.tsx or layout.tsx).`
        });
      }
    }
  }
}

function checkAssetsAndMilestoneDepth(params: {
  readonly requireVisualAssets: boolean;
  readonly highCraftLocked: boolean;
  readonly tasks: readonly MicroTask[];
  readonly selectedTask?: MicroTask | undefined;
  readonly diskTasksMarkdown: string | null;
  readonly publicAssets: readonly ScannedAsset[];
  readonly nonTestSourceFiles: readonly ScannedFile[];
  readonly canonicalRoot: string;
  readonly fsHooks?: WorkspaceFsHooks | undefined;
  readonly pushFinding: (f: CraftSecurityFinding) => void;
  readonly addChecked: (p: string) => void;
}): void {
  const isAssetTaskScoped =
    params.selectedTask === undefined ||
    params.selectedTask.fileWhitelist.some((f) => f.startsWith("public/"));

  if (params.requireVisualAssets && isAssetTaskScoped) {
    let validAssetCount = 0;
    for (const asset of params.publicAssets) {
      params.addChecked(asset.relPath);
      if (hasValidVisualAssetContent(asset)) {
        validAssetCount += 1;
      } else {
        params.pushFinding({
          severity: "HIGH",
          code: "MISSING_VISUAL_ASSETS",
          path: asset.relPath,
          line: 1,
          detail: `${asset.relPath}:1: Visual asset file is empty or malformed (${asset.sizeBytes} bytes).`,
          remediation: `Replace "${asset.relPath}" with a valid, non-empty visual asset.`,
          fixDirective: `${asset.relPath}:1 [MISSING_VISUAL_ASSETS] Replace empty/invalid visual asset "${asset.relPath}" with real non-empty SVG, Lottie JSON, or WebP/PNG/JPG content.`
        });
      }
    }

    if (validAssetCount === 0) {
      params.pushFinding({
        severity: "HIGH",
        code: "MISSING_VISUAL_ASSETS",
        path: "public",
        line: 1,
        detail:
          "public/:1: SPEC.md requires visual assets, but public/ contains zero valid non-empty .svg, Lottie .json, .webp, .png, or .jpg assets.",
        remediation:
          "Create real non-empty visual assets under public/ (e.g. public/svg/brand-mark.svg, public/lottie/stage-telemetry.json).",
        fixDirective:
          "public/:1 [MISSING_VISUAL_ASSETS] Add real non-empty visual assets (.svg, Lottie .json, .webp, .png, or .jpg) under public/ matching SPEC.md visualAssetPlan."
      });
    }
  }

  if (!params.highCraftLocked) {
    return;
  }

  const substantiveNonTestSrc = params.nonTestSourceFiles.filter(
    (f) =>
      (f.relPath.startsWith("src/") ||
        f.relPath.startsWith("app/") ||
        f.relPath.startsWith("pages/") ||
        f.relPath.startsWith("components/") ||
        f.relPath.startsWith("lib/")) &&
      isSubstantiveSourceFile(f)
  );

  if (
    params.selectedTask === undefined &&
    params.tasks.length >= 4 &&
    substantiveNonTestSrc.length <= 1
  ) {
    const stubPath = params.nonTestSourceFiles[0]?.relPath ?? "TASKS.md";
    params.pushFinding({
      severity: "HIGH",
      code: "SHALLOW_MILESTONE_STUB",
      path: stubPath,
      line: 1,
      detail: `${stubPath}:1: High-craft build collapsed into ${substantiveNonTestSrc.length} substantive source file(s) across ${params.tasks.length} milestone tasks.`,
      remediation:
        "Implement substantive, decomposed modules across all milestone tasks instead of a single-file stub.",
      fixDirective: `${stubPath}:1 [SHALLOW_MILESTONE_STUB] Expand shallow single-file implementation into substantive modules for each milestone task in TASKS.md.`
    });
  }

  const sourceMap = new Map(params.nonTestSourceFiles.map((f) => [f.relPath.toLowerCase(), f]));
  const tasksToVerify =
    params.selectedTask !== undefined ? [params.selectedTask] : params.tasks;

  const extraDiskWhitelists =
    params.diskTasksMarkdown !== null && params.selectedTask === undefined
      ? parseDiskTasksWhitelists(params.diskTasksMarkdown)
      : [];

  const taskWhitelistPairs: Array<{ readonly taskId: string; readonly title: string; readonly files: readonly string[] }> =
    tasksToVerify.map((t) => ({ taskId: t.id, title: t.title, files: t.fileWhitelist }));

  const seenTaskIds = new Set(tasksToVerify.map((t) => t.id));
  for (const extra of extraDiskWhitelists) {
    if (!seenTaskIds.has(extra.taskId)) {
      taskWhitelistPairs.push({ taskId: extra.taskId, title: extra.taskId, files: extra.files });
    }
  }

  for (const task of taskWhitelistPairs) {
    const nonTestSourceTargets = task.files.filter((rel) => {
      const lower = rel.toLowerCase();
      const ext = path.posix.extname(lower);
      return !TEST_FILE_RE.test(lower) && (SOURCE_CODE_EXTS.has(ext) || STYLE_AND_MARKUP_EXTS.has(ext));
    });

    for (const rel of nonTestSourceTargets) {
      params.addChecked(rel);
      const scanned = sourceMap.get(rel.toLowerCase());
      if (scanned === undefined) {
        const check = readContainedFile(params.canonicalRoot, rel, params.fsHooks);
        if (!check.exists || check.content === null) {
          params.pushFinding({
            severity: "HIGH",
            code: "SHALLOW_MILESTONE_STUB",
            path: rel,
            line: 1,
            detail: `${rel}:1: Milestone task ${task.taskId} (${task.title}) expects substantive file "${rel}", which is missing.`,
            remediation: `Create substantive implementation at "${rel}" for ${task.taskId}.`,
            fixDirective: `${rel}:1 [SHALLOW_MILESTONE_STUB] Create substantive implementation file "${rel}" required by ${task.taskId} (${task.title}).`
          });
        }
        continue;
      }

      if (!isSubstantiveSourceFile(scanned)) {
        params.pushFinding({
          severity: "HIGH",
          code: "SHALLOW_MILESTONE_STUB",
          path: rel,
          line: 1,
          detail: `${rel}:1: Milestone task ${task.taskId} file "${rel}" is a shallow stub (< 3 non-empty lines or < 40 code chars).`,
          remediation: `Replace the shallow stub in "${rel}" with real implementation logic for ${task.taskId}.`,
          fixDirective: `${rel}:1 [SHALLOW_MILESTONE_STUB] Replace shallow stub in "${rel}" with substantive implementation for ${task.taskId}.`
        });
      }
    }
  }
}

function checkAntiSlopStructures(params: {
  readonly nonTestSourceFiles: readonly ScannedFile[];
  readonly importGraph: ReturnType<typeof buildImportGraph>;
  readonly pushFinding: (f: CraftSecurityFinding) => void;
}): void {
  const lockedMotionImportsInProject = new Set<string>();
  for (const node of params.importGraph.nodes.values()) {
    for (const pkg of node.runtimePackages.keys()) {
      if (TRACKED_MOTION_PACKAGES.has(pkg)) {
        lockedMotionImportsInProject.add(pkg);
      }
    }
  }
  const hasAnyLockedMotionImport = lockedMotionImportsInProject.size > 0;

  const uiFiles: ScannedFile[] = [];

  for (const file of params.nonTestSourceFiles) {
    if (!SOURCE_CODE_EXTS.has(file.ext)) {
      continue;
    }

    const node = params.importGraph.nodes.get(file.relPath);
    if (node !== undefined) {
      for (const bannedPkg of BANNED_PARTICLE_PACKAGES) {
        const line = node.allPackages.get(bannedPkg);
        if (line !== undefined) {
          params.pushFinding({
            severity: "HIGH",
            code: "ANTI_SLOP_PARTICLE_CANVAS",
            path: file.relPath,
            line,
            detail: `${file.relPath}:${line}: Banned particle-loop dependency "${bannedPkg}" imported in high-craft build.`,
            remediation: `Remove "${bannedPkg}" from "${file.relPath}" and implement blueprint-locked motion choreography.`,
            fixDirective: `${file.relPath}:${line} [ANTI_SLOP_PARTICLE_CANVAS] Remove banned particle package "${bannedPkg}" and replace with blueprint-locked GSAP/Lenis/Motion/Lottie choreography.`
          });
        }
      }
    }

    const commentStripped = stripJsCommentsPreservingLines(file.content);
    const has2dContext = /\bgetContext\s*\(\s*["'`]2d["'`]\s*\)/.test(commentStripped);
    const rafMatch = /\brequestAnimationFrame\s*\(/.exec(commentStripped);
    if (has2dContext && rafMatch !== null) {
      const codeOnly = stripJsStringsAndCommentsPreservingLines(file.content);
      const hasRandomDotLoop =
        (/\bMath\s*\.\s*random\s*\(/.test(codeOnly) &&
          (/\.\s*arc\s*\(/.test(codeOnly) ||
            /\.\s*fillRect\s*\(/.test(codeOnly) ||
            /\b(?:particles?|dots?|stars?|confetti)\b/i.test(codeOnly))) ||
        (/\b(?:particles?|floatingDots|dotCount)\b/i.test(codeOnly) &&
          (/\.\s*arc\s*\(/.test(codeOnly) || /\.\s*fillRect\s*\(/.test(codeOnly)));

      const fileImportsMotion =
        node !== undefined &&
        Array.from(node.runtimePackages.keys()).some((p) => TRACKED_MOTION_PACKAGES.has(p));

      if (hasRandomDotLoop && (!hasAnyLockedMotionImport || !fileImportsMotion)) {
        const rafLine = lineNumberAt(commentStripped, rafMatch.index);
        params.pushFinding({
          severity: "HIGH",
          code: "ANTI_SLOP_PARTICLE_CANVAS",
          path: file.relPath,
          line: rafLine,
          detail: `${file.relPath}:${rafLine}: Bare 2D random-dot/particle requestAnimationFrame canvas loop detected without locked motion library choreography.`,
          remediation: `Replace the bare 2D particle loop at ${file.relPath}:${rafLine} with GSAP/Lenis/Motion/Lottie or pre-rendered WebP frame-sequence choreography.`,
          fixDirective: `${file.relPath}:${rafLine} [ANTI_SLOP_PARTICLE_CANVAS] Replace bare 2D random-dot/particle requestAnimationFrame loop with locked motion library choreography (GSAP/Lenis/Motion/Lottie/WebP sequence).`
        });
      }
    }

    if (
      file.ext === ".tsx" ||
      file.ext === ".jsx" ||
      file.ext === ".vue" ||
      file.ext === ".svelte" ||
      file.ext === ".astro"
    ) {
      uiFiles.push(file);
    }
  }

  if (uiFiles.length > 0) {
    let hasInteractiveStateOrHandlers = false;
    for (const uiFile of uiFiles) {
      const stripped = stripJsCommentsPreservingLines(uiFile.content);
      const hasHooks =
        /\b(?:useState|useReducer|useTransition|useOptimistic|useActionState|createSignal|defineModel)\s*\(/.test(
          stripped
        ) || /\$(?:state|derived)\s*\(/.test(stripped);
      const hasHandlers =
        /\b(?:onClick|onChange|onSubmit|onInput|onKeyDown|onKeyUp|onPointerMove|onPointerEnter|onPointerDown|onScroll|addEventListener|@click|on:click)\b/.test(
          stripped
        );
      const hasInteractiveTags =
        /<(?:button|form|input|select|textarea|details|dialog)\b/i.test(stripped) ||
        /\brole\s*=\s*["'](?:tab|dialog|switch|slider|combobox)["']/i.test(stripped);

      if (hasHooks || hasHandlers || hasInteractiveTags) {
        hasInteractiveStateOrHandlers = true;
        break;
      }
    }

    if (!hasInteractiveStateOrHandlers) {
      const primaryUi =
        uiFiles.find((f) => /(?:^|\/)page\.(?:tsx|jsx)$/i.test(f.relPath)) ?? uiFiles[0];
      if (primaryUi !== undefined) {
        params.pushFinding({
          severity: "HIGH",
          code: "ANTI_SLOP_STATIC_UI",
          path: primaryUi.relPath,
          line: 1,
          detail: `${primaryUi.relPath}:1: UI components lack interactive state or event handlers beyond static link markup.`,
          remediation: `Add real interactive state/handlers (useState/useReducer, onClick/onSubmit, filter/chapter tabs, or interactive controls) to ${primaryUi.relPath}.`,
          fixDirective: `${primaryUi.relPath}:1 [ANTI_SLOP_STATIC_UI] Add interactive state and event handlers (e.g. useState, onClick/onChange/onSubmit, chapter tabs, or drawer controls) beyond static links.`
        });
      }
    }
  }
}

function hasSchemaValidationInCode(content: string): boolean {
  const commentStripped = stripJsCommentsPreservingLines(content);
  return (
    /\.(?:safeParse|safeParseAsync|parse|parseAsync)\s*\(/.test(commentStripped) ||
    /\bz\.(?:object|string|number|array|enum|union|discriminatedUnion)\s*\(/.test(
      commentStripped
    ) ||
    /\bv\.(?:object|string|parse|safeParse)\s*\(/.test(commentStripped) ||
    /\byup\.(?:object|string)\b/.test(commentStripped) ||
    /\bzodResolver\s*\(/.test(commentStripped) ||
    /\bnew\s+Ajv\s*\(/.test(commentStripped)
  );
}

function fileOrLocalGraphHasSchemaValidation(
  startRelPath: string,
  fileMap: ReadonlyMap<string, ScannedFile>,
  importGraph: ReturnType<typeof buildImportGraph>
): boolean {
  const visited = new Set<string>();
  const queue = [startRelPath];
  let idx = 0;

  while (idx < queue.length) {
    const current = queue[idx];
    idx += 1;
    if (current === undefined || visited.has(current)) {
      continue;
    }
    visited.add(current);

    const file = fileMap.get(current);
    if (file !== undefined && hasSchemaValidationInCode(file.content)) {
      return true;
    }

    const node = importGraph.nodes.get(current);
    if (node !== undefined) {
      for (const dep of node.localDeps) {
        if (!visited.has(dep)) {
          queue.push(dep);
        }
      }
    }
  }

  return false;
}

function checkTargetBlankRelNoopener(
  relPath: string,
  commentStripped: string,
  pushFinding: (f: CraftSecurityFinding) => void
): void {
  const targetRe = /\btarget\s*=\s*(?:\{\s*)?["'`]_blank["'`]\s*\}?/g;
  let match = targetRe.exec(commentStripped);

  while (match !== null) {
    const matchIdx = match.index;
    const lineNum = lineNumberAt(commentStripped, matchIdx);

    // Find enclosing opening tag start '<' and end '>'
    let tagStart = matchIdx;
    while (tagStart > 0 && commentStripped[tagStart] !== "<") {
      if (matchIdx - tagStart > 600) {
        tagStart = -1;
        break;
      }
      tagStart -= 1;
    }

    let tagEnd = matchIdx + match[0].length;
    let jsxBraceDepth = 0;
    while (tagEnd < commentStripped.length) {
      const ch = commentStripped[tagEnd];
      if (ch === "{") {
        jsxBraceDepth += 1;
      } else if (ch === "}") {
        jsxBraceDepth = Math.max(0, jsxBraceDepth - 1);
      } else if (ch === ">" && jsxBraceDepth === 0) {
        break;
      }
      if (tagEnd - matchIdx > 600) {
        break;
      }
      tagEnd += 1;
    }

    const tagSnippet =
      tagStart >= 0 ? commentStripped.slice(tagStart, Math.min(tagEnd + 1, commentStripped.length)) : "";

    const relAttrRe = /\brel\s*=\s*(?:\{\s*)?["'`]([^"'`]+)["'`]\s*\}?/i;
    const relMatch = relAttrRe.exec(tagSnippet);
    const relValue = relMatch?.[1]?.toLowerCase() ?? "";
    const hasNoopener = /\bnoopener\b/.test(relValue);

    if (!hasNoopener) {
      pushFinding({
        severity: "HIGH",
        code: "OWASP_SECURITY_VIOLATION",
        path: relPath,
        line: lineNum,
        detail: `${relPath}:${lineNum}: External link uses target="_blank" without rel="noopener" (tabnabbing risk).`,
        remediation: `Add rel="noopener noreferrer" alongside target="_blank" at ${relPath}:${lineNum}.`,
        fixDirective: `${relPath}:${lineNum} [OWASP_SECURITY_VIOLATION] Add rel="noopener noreferrer" to the target="_blank" anchor element.`
      });
    }

    match = targetRe.exec(commentStripped);
  }
}

function scanFileForOwaspViolations(params: {
  readonly file: ScannedFile;
  readonly fileMap: ReadonlyMap<string, ScannedFile>;
  readonly importGraph: ReturnType<typeof buildImportGraph>;
  readonly pushFinding: (f: CraftSecurityFinding) => void;
}): void {
  const { file, fileMap, importGraph, pushFinding } = params;
  const isEnvFile = path.posix.basename(file.relPath).startsWith(".env");
  const commentStripped = isEnvFile
    ? file.content
        .split(/\r?\n/)
        .map((l) => (l.trimStart().startsWith("#") ? "" : l))
        .join("\n")
    : stripJsCommentsPreservingLines(file.content);

  const codeOnly = isEnvFile ? "" : stripJsStringsAndCommentsPreservingLines(file.content);
  const linesCommentStripped = commentStripped.split(/\r?\n/);
  const linesCodeOnly = codeOnly.split(/\r?\n/);

  // 1. Line-based scans
  for (let i = 0; i < linesCommentStripped.length; i += 1) {
    const rawLine = linesCommentStripped[i] ?? "";
    const codeLine = linesCodeOnly[i] ?? "";
    const lineNum = i + 1;

    // NEXT_PUBLIC_* / VITE_* secret patterns
    const publicSecretNameRe =
      /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD|PASSWD|SIGNING_KEY|CLIENT_SECRET|AUTH_SECRET|JWT_SECRET|ADMIN_TOKEN|ACCESS_KEY|API_KEY|SECRET_KEY|WEBHOOK_SECRET)\b/;
    const publicSecretValueRe =
      /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]+\s*[:=]\s*["']?(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]+|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)/;

    const nameMatch = publicSecretNameRe.exec(rawLine);
    const valueMatch = publicSecretValueRe.exec(rawLine);
    if (nameMatch !== null || valueMatch !== null) {
      const varName = sanitizeExternalText(nameMatch?.[0] ?? "NEXT_PUBLIC_*/VITE_*", 80);
      pushFinding({
        severity: "CRITICAL",
        code: "OWASP_SECURITY_VIOLATION",
        path: file.relPath,
        line: lineNum,
        detail: `${file.relPath}:${lineNum}: Client-exposed environment variable "${varName}" leaks sensitive secret/credential pattern.`,
        remediation: `Move "${varName}" to a server-only environment variable without NEXT_PUBLIC_ or VITE_ prefix.`,
        fixDirective: `${file.relPath}:${lineNum} [OWASP_SECURITY_VIOLATION] Remove secret exposure from "${varName}" and keep credentials in server-only environment variables.`
      });
    }

    if (isEnvFile) {
      continue;
    }

    // Unguarded dangerouslySetInnerHTML
    if (/\bdangerouslySetInnerHTML\b/.test(rawLine)) {
      const contextWindow = linesCommentStripped
        .slice(Math.max(0, i - 2), Math.min(linesCommentStripped.length, i + 4))
        .join("\n");
      const hasSanitizer = /\b(?:DOMPurify\.sanitize|sanitizeHtml|xss)\s*\(/.test(contextWindow);
      if (!hasSanitizer) {
        pushFinding({
          severity: "HIGH",
          code: "OWASP_SECURITY_VIOLATION",
          path: file.relPath,
          line: lineNum,
          detail: `${file.relPath}:${lineNum}: Unguarded dangerouslySetInnerHTML without HTML sanitizer (XSS risk).`,
          remediation: `Replace dangerouslySetInnerHTML with safe JSX or wrap HTML input with DOMPurify.sanitize() at ${file.relPath}:${lineNum}.`,
          fixDirective: `${file.relPath}:${lineNum} [OWASP_SECURITY_VIOLATION] Remove unguarded dangerouslySetInnerHTML or wrap input with DOMPurify.sanitize().`
        });
      }
    }

    // Unguarded innerHTML = / outerHTML = / document.write(
    if (
      /\b(?:innerHTML|outerHTML)\s*=/.test(codeLine) ||
      /\bdocument\s*\.\s*write\s*\(/.test(codeLine)
    ) {
      const hasSanitizer = /\b(?:DOMPurify\.sanitize|sanitizeHtml|xss)\s*\(/.test(rawLine);
      if (!hasSanitizer) {
        pushFinding({
          severity: "HIGH",
          code: "OWASP_SECURITY_VIOLATION",
          path: file.relPath,
          line: lineNum,
          detail: `${file.relPath}:${lineNum}: Unguarded DOM HTML sink (innerHTML/outerHTML/document.write) without sanitization.`,
          remediation: `Use textContent or sanitize HTML via DOMPurify.sanitize() at ${file.relPath}:${lineNum}.`,
          fixDirective: `${file.relPath}:${lineNum} [OWASP_SECURITY_VIOLATION] Replace unguarded innerHTML/document.write sink with textContent or DOMPurify.sanitize().`
        });
      }
    }

    // eval( and new Function(
    if (
      /(?:^|[^A-Za-z0-9_$.])(?:window\.|globalThis\.)?eval\s*\(/.test(codeLine) ||
      /\bnew\s+Function\s*\(/.test(codeLine)
    ) {
      pushFinding({
        severity: "CRITICAL",
        code: "OWASP_SECURITY_VIOLATION",
        path: file.relPath,
        line: lineNum,
        detail: `${file.relPath}:${lineNum}: Dynamic code execution (eval or new Function) violates OWASP script-injection policy.`,
        remediation: `Remove eval() / new Function() at ${file.relPath}:${lineNum} and use static typed logic.`,
        fixDirective: `${file.relPath}:${lineNum} [OWASP_SECURITY_VIOLATION] Remove dynamic eval() / new Function() execution.`
      });
    }
  }

  if (isEnvFile) {
    return;
  }

  // 2. target="_blank" missing rel="noopener"
  checkTargetBlankRelNoopener(file.relPath, commentStripped, pushFinding);

  // 3. Access-Control-Allow-Origin: * paired with credentials
  const wildcardAcaoMatch =
    /(?:["'`]?Access-Control-Allow-Origin["'`]?\s*[:,]\s*["'`]\*["'`]|setHeader\s*\(\s*["'`]Access-Control-Allow-Origin["'`]\s*,\s*["'`]\*["'`]|\borigin\s*:\s*["'`]\*["'`])/.exec(
      commentStripped
    );
  const credentialsMatch =
    /(?:["'`]?Access-Control-Allow-Credentials["'`]?\s*[:,]\s*(?:true|["'`]true["'`])|setHeader\s*\(\s*["'`]Access-Control-Allow-Credentials["'`]\s*,\s*["'`]true["'`]|\bcredentials\s*:\s*true)/.exec(
      commentStripped
    );
  if (wildcardAcaoMatch !== null && credentialsMatch !== null) {
    const corsLine = lineNumberAt(commentStripped, wildcardAcaoMatch.index);
    pushFinding({
      severity: "CRITICAL",
      code: "OWASP_SECURITY_VIOLATION",
      path: file.relPath,
      line: corsLine,
      detail: `${file.relPath}:${corsLine}: Wildcard Access-Control-Allow-Origin: * paired with credentials enabled.`,
      remediation: `Restrict Access-Control-Allow-Origin to an explicit origin allowlist instead of "*" when credentials are enabled.`,
      fixDirective: `${file.relPath}:${corsLine} [OWASP_SECURITY_VIOLATION] Replace wildcard Access-Control-Allow-Origin: * with an explicit origin allowlist when credentials are true.`
    });
  }

  // 4. API & Form handlers missing schema validation
  if (SOURCE_CODE_EXTS.has(file.ext)) {
    const isRouteFile =
      /(?:^|\/)(?:api\/.*\/route|route|pages\/api\/.*)\.(?:[cm]?[jt]sx?)$/i.test(file.relPath);
    const hasMutatingExportMatch =
      /\bexport\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b/.exec(commentStripped) ??
      /\bexport\s+const\s+(?:POST|PUT|PATCH|DELETE)\s*=/.exec(commentStripped) ??
      /\b(?:app|router|server)\s*\.\s*(?:post|put|patch)\s*\(/.exec(commentStripped);
    const isServerAction =
      /["']use server["']/.test(commentStripped) &&
      /\bexport\s+(?:async\s+)?function\b/.test(commentStripped);
    const readsUntrustedPayloadMatch =
      /\.\s*(?:json|formData)\s*\(\s*\)/.exec(commentStripped) ??
      /\breq\s*\.\s*body\b/.exec(commentStripped);

    if (
      hasMutatingExportMatch !== null ||
      isServerAction ||
      (isRouteFile && readsUntrustedPayloadMatch !== null)
    ) {
      const handlerMatch =
        hasMutatingExportMatch ?? readsUntrustedPayloadMatch ?? /export\s+/.exec(commentStripped);
      const handlerLine = handlerMatch !== null ? lineNumberAt(commentStripped, handlerMatch.index) : 1;
      if (!fileOrLocalGraphHasSchemaValidation(file.relPath, fileMap, importGraph)) {
        pushFinding({
          severity: "HIGH",
          code: "OWASP_SECURITY_VIOLATION",
          path: file.relPath,
          line: handlerLine,
          detail: `${file.relPath}:${handlerLine}: API/server handler processes request input without strict schema validation (e.g. Zod safeParse).`,
          remediation: `Validate request payloads with a Zod schema (safeParse/parse) before processing in ${file.relPath}:${handlerLine}.`,
          fixDirective: `${file.relPath}:${handlerLine} [OWASP_SECURITY_VIOLATION] Add strict schema validation (e.g. Zod safeParse) to API/server handler "${file.relPath}".`
        });
      }
    }

    const formSubmitMatch =
      /<form\b[^>]*\bonSubmit\s*=/.exec(commentStripped) ??
      /\bonSubmit\s*=\s*\{/.exec(commentStripped);
    if (formSubmitMatch !== null) {
      const submitLine = lineNumberAt(commentStripped, formSubmitMatch.index);
      if (!fileOrLocalGraphHasSchemaValidation(file.relPath, fileMap, importGraph)) {
        pushFinding({
          severity: "HIGH",
          code: "OWASP_SECURITY_VIOLATION",
          path: file.relPath,
          line: submitLine,
          detail: `${file.relPath}:${submitLine}: Form submit handler lacks schema validation (e.g. Zod safeParse).`,
          remediation: `Validate form state against a strict schema (Zod safeParse) in ${file.relPath}:${submitLine} or an imported validation module.`,
          fixDirective: `${file.relPath}:${submitLine} [OWASP_SECURITY_VIOLATION] Wire strict schema validation (e.g. Zod safeParse) into form submit handler at ${file.relPath}:${submitLine}.`
        });
      }
    }
  }
}

function checkRequiredSecurityHeaders(params: {
  readonly nonTestFiles: readonly ScannedFile[];
  readonly configFiles: readonly ScannedFile[];
  readonly pushFinding: (f: CraftSecurityFinding) => void;
}): void {
  const combinedHeaderTexts: string[] = [];
  for (const file of [...params.configFiles, ...params.nonTestFiles]) {
    const text =
      SOURCE_CODE_EXTS.has(file.ext) ? stripJsCommentsPreservingLines(file.content) : file.content;
    combinedHeaderTexts.push(text);
  }
  const corpus = combinedHeaderTexts.join("\n").toLowerCase();

  const preferredTarget =
    params.configFiles.find((f) => /^(?:next\.config|middleware|proxy)/i.test(path.posix.basename(f.relPath)))?.relPath ??
    params.nonTestFiles.find((f) => /headers\.(?:[cm]?[jt]s)$/i.test(f.relPath))?.relPath ??
    params.nonTestFiles.find((f) => /(?:^|\/)layout\.(?:[jt]sx?)$/i.test(f.relPath))?.relPath ??
    params.configFiles[0]?.relPath ??
    params.nonTestFiles[0]?.relPath ??
    "next.config.ts";

  for (const header of REQUIRED_SECURITY_HEADERS) {
    if (!corpus.includes(header.toLowerCase())) {
      params.pushFinding({
        severity: "HIGH",
        code: "OWASP_SECURITY_VIOLATION",
        path: preferredTarget,
        line: 1,
        detail: `${preferredTarget}:1: Missing mandatory OWASP security header "${header}" across middleware, config, and header modules.`,
        remediation: `Configure "${header}" in ${preferredTarget} (or src/middleware.ts / src/lib/security/headers.ts).`,
        fixDirective: `${preferredTarget}:1 [OWASP_SECURITY_VIOLATION] Add mandatory "${header}" security header in middleware, next.config, or security headers module.`
      });
    }
  }
}

/**
 * Deterministically audits dependency-to-import parity, real visual assets, milestone task depth,
 * anti-slop structural craft rules, and OWASP web security controls across a workspace.
 */
export function runStaticCraftAndSecurityGate(
  input: CraftSecurityGateInput
): CraftSecurityGateResult {
  const policy = resolveCraftAndSecurityPolicy({
    project: input.project,
    blueprint: input.blueprint,
    canonicalRoot: input.canonicalRoot,
    fsHooks: input.fsHooks
  });

  const checkedPathSet = new Set<string>();
  const addChecked = (relPath: string): void => {
    checkedPathSet.add(relPath.normalize("NFC").toLowerCase());
  };
  const findings: CraftSecurityFinding[] = [];
  const pushFinding = (f: CraftSecurityFinding): void => {
    findings.push(f);
  };

  if (!policy.highCraftLocked && !policy.securityLocked && !policy.requireVisualAssets) {
    return {
      highCraftLocked: false,
      securityLocked: false,
      requireVisualAssets: false,
      checkedPaths: [],
      findings: []
    };
  }

  const scan = scanWorkspaceTree(input.canonicalRoot, input.fsHooks);
  for (const escapedPath of scan.escapedPaths) {
    addChecked(escapedPath);
    pushFinding({
      severity: "CRITICAL",
      code: "SYMLINK_ESCAPE_DETECTED",
      path: escapedPath,
      line: 1,
      detail: `${escapedPath}:1: Symbolic link escapes workspace root containment.`,
      remediation: `Remove escaping symlink "${escapedPath}" and replace with a regular contained file.`,
      fixDirective: `${escapedPath}:1 [SYMLINK_ESCAPE_DETECTED] Remove escaping symlink "${escapedPath}".`
    });
  }

  const nonTestSourceFiles = scan.sourceFiles.filter((f) => !f.isTest);
  const allNonTestMap = new Map<string, ScannedFile>();
  for (const f of [...nonTestSourceFiles, ...scan.configFiles]) {
    addChecked(f.relPath);
    if (!allNonTestMap.has(f.relPath)) {
      allNonTestMap.set(f.relPath, f);
    }
  }

  const importGraph = buildImportGraph({
    nonTestFiles: nonTestSourceFiles,
    canonicalRoot: input.canonicalRoot,
    fsHooks: input.fsHooks
  });

  if ((policy.highCraftLocked || policy.securityLocked) && input.selectedTask === undefined) {
    checkDependencyImportParity({
      canonicalRoot: input.canonicalRoot,
      blueprint: input.blueprint,
      highCraftLocked: policy.highCraftLocked,
      securityLocked: policy.securityLocked,
      importGraph,
      nonTestSourceFiles,
      fsHooks: input.fsHooks,
      pushFinding,
      addChecked
    });
  }

  if (policy.requireVisualAssets || policy.highCraftLocked) {
    checkAssetsAndMilestoneDepth({
      requireVisualAssets: policy.requireVisualAssets,
      highCraftLocked: policy.highCraftLocked,
      tasks: input.tasks,
      selectedTask: input.selectedTask,
      diskTasksMarkdown: policy.diskTasksMarkdown,
      publicAssets: scan.publicAssets,
      nonTestSourceFiles,
      canonicalRoot: input.canonicalRoot,
      fsHooks: input.fsHooks,
      pushFinding,
      addChecked
    });
  }

  if (policy.highCraftLocked) {
    checkAntiSlopStructures({
      nonTestSourceFiles,
      importGraph,
      pushFinding
    });
  }

  if (policy.securityLocked) {
    const scannableFiles = Array.from(allNonTestMap.values()).sort((a, b) =>
      compareUtf16(a.relPath, b.relPath)
    );
    const changedLower = new Set(input.changedFiles.map((c) => c.normalize("NFC").toLowerCase()));
    const scopedFiles =
      input.selectedTask !== undefined && changedLower.size > 0
        ? scannableFiles.filter(
            (f) =>
              changedLower.has(f.relPath.normalize("NFC").toLowerCase()) ||
              input.selectedTask?.fileWhitelist.some(
                (w) => w.normalize("NFC").toLowerCase() === f.relPath.normalize("NFC").toLowerCase()
              ) === true
          )
        : scannableFiles;

    for (const file of scopedFiles) {
      scanFileForOwaspViolations({
        file,
        fileMap: allNonTestMap,
        importGraph,
        pushFinding
      });
    }

    const shouldCheckGlobalHeaders =
      input.selectedTask === undefined ||
      /\b(?:security|header|owasp|csp)\b/i.test(
        `${input.selectedTask.title} ${input.selectedTask.fileWhitelist.join(" ")}`
      );
    if (shouldCheckGlobalHeaders) {
      checkRequiredSecurityHeaders({
        nonTestFiles: nonTestSourceFiles,
        configFiles: scan.configFiles,
        pushFinding
      });
    }
  }

  return {
    highCraftLocked: policy.highCraftLocked,
    securityLocked: policy.securityLocked,
    requireVisualAssets: policy.requireVisualAssets,
    checkedPaths: Array.from(checkedPathSet).sort(compareUtf16),
    findings
  };
}
