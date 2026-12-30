import { z } from "zod";
import { escapeMarkdownTableCell, sanitizeMarkdownText } from "./blueprint.js";
import { canonicalizeJson, sha256CanonicalJson } from "./canonical-json.js";
import {
  EARS_REQUIREMENT_ID_REGEX,
  MAX_BLUEPRINT_REQUIREMENTS,
  MAX_DAG_TASKS,
  MAX_TASK_DEPS,
  MAX_TASK_FILES,
  MAX_VERIFICATION_GATES,
  TASK_ID_REGEX,
  TaskGraphContractSchema,
  TaskStageSchema,
  isBlueprintContractV1,
  type BlueprintContract,
  type EarsRequirement,
  type MicroTask,
  type ProjectState,
  type TaskGraphContract,
  type TaskStage,
  type TaskWave,
  type TraceabilityRow,
  type UniversalCategory
} from "./contracts.js";
import { isMultiMilestoneWebBuild } from "./web-craft.js";

export type TaskGraphErrorCode =
  | "INVALID_TASK_INPUT"
  | "DUPLICATE_TASK_ID"
  | "UNKNOWN_DEPENDENCY"
  | "CYCLIC_DEPENDENCY"
  | "INVALID_WHITELIST_PATH"
  | "FILE_OWNERSHIP_CONFLICT"
  | "UNKNOWN_REQUIREMENT_REF"
  | "UNCOVERED_REQUIREMENTS"
  | "UNSAFE_VERIFICATION_GATE"
  | "SHALLOW_BUILD_REJECTED"
  | "LEGACY_BLUEPRINT_UNSUPPORTED";

export class TaskGraphError extends Error {
  public readonly code: TaskGraphErrorCode;

  public constructor(code: TaskGraphErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "TaskGraphError";
    this.code = code;
  }
}

export const MicroTaskInputSchema = z.strictObject({
  id: z.string().trim().min(1).max(32).optional(),
  title: z.string().trim().min(1).max(200),
  description: z.string().trim().min(1).max(600),
  stage: TaskStageSchema.optional(),
  requirementIds: z
    .array(z.string().trim().min(1).max(32))
    .min(1)
    .max(MAX_BLUEPRINT_REQUIREMENTS),
  dependsOn: z.array(z.string().trim().min(1).max(32)).max(MAX_TASK_DEPS).optional(),
  fileWhitelist: z.array(z.string().max(300)).min(1).max(MAX_TASK_FILES),
  verificationGates: z.array(z.string().max(400)).min(1).max(MAX_VERIFICATION_GATES),
  estimatedMinutes: z.number().int().min(5).max(30).optional(),
  exclusive: z.boolean().optional()
});
export type MicroTaskInput = z.infer<typeof MicroTaskInputSchema>;

export interface CompileTaskGraphInput {
  readonly project: ProjectState;
  readonly tasks?: readonly MicroTaskInput[] | undefined;
  readonly now?: Date | undefined;
}

const CONTROL_AND_BIDI_RE =
  /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;
const MARKDOWN_HTML_META_RE = /[`<>]/;
const PERCENT_ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00)/i;
const UNSAFE_GATE_SYNTAX_RE = /\{\{|\}\}|\$\{|\$\(/;
const UNSAFE_GATE_CHAR_RE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/;
const GLOB_WILDCARD_RE = /[*?[\]]/;
const WINDOWS_DEVICE_PREFIX_RE = /^(?:\\\\|\\\/|\/\/)[.?](?:\\|\/)/;
const UNC_PREFIX_RE = /^(?:\\\\|\/\/)/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const WINDOWS_RESERVED_DEVICE_NAME_RE =
  /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00B9\u00B2\u00B3])$/iu;
const MAX_WHITELIST_PATH_LEN = 240;

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function formatTaskId(seq: number): string {
  return `TASK-${String(seq).padStart(3, "0")}`;
}

function getAncestorPrefixes(lowerPath: string): string[] {
  const segments = lowerPath.split("/");
  const prefixes: string[] = [];
  for (let i = 1; i < segments.length; i += 1) {
    prefixes.push(segments.slice(0, i).join("/"));
  }
  return prefixes;
}

/**
 * Normalizes and strictly validates a repository-relative POSIX file path for micro-task ownership.
 */
export function normalizeRepoRelativePath(rawPath: string): string {
  if (typeof rawPath !== "string" || rawPath.includes("\0") || CONTROL_AND_BIDI_RE.test(rawPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not contain null bytes, control characters, or invisible Unicode overrides."
    );
  }

  if (rawPath.length === 0 || rawPath.trim().length === 0) {
    throw new TaskGraphError("INVALID_WHITELIST_PATH", "Whitelist file path must not be empty.");
  }

  if (rawPath !== rawPath.trim()) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not have leading or trailing whitespace."
    );
  }

  const canonicalPath = rawPath.normalize("NFC");
  if (
    canonicalPath.includes("\0") ||
    CONTROL_AND_BIDI_RE.test(canonicalPath) ||
    canonicalPath.length === 0 ||
    canonicalPath !== canonicalPath.trim()
  ) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path failed canonical Unicode safety validation."
    );
  }

  if (MARKDOWN_HTML_META_RE.test(canonicalPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      `Whitelist file path "${sanitizeMarkdownText(canonicalPath, 80)}" must not contain Markdown or HTML metacharacters.`
    );
  }

  if (PERCENT_ENCODED_TRAVERSAL_RE.test(canonicalPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not contain percent-encoded path traversal, separator, or null sequences."
    );
  }

  if (GLOB_WILDCARD_RE.test(canonicalPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      `Whitelist file path "${sanitizeMarkdownText(canonicalPath, 80)}" must not contain glob wildcards.`
    );
  }

  if (WINDOWS_DEVICE_PREFIX_RE.test(canonicalPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not use a Windows device namespace prefix."
    );
  }

  if (UNC_PREFIX_RE.test(canonicalPath)) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not be a UNC network path."
    );
  }

  if (WINDOWS_DRIVE_RE.test(canonicalPath) || canonicalPath.includes(":")) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must not contain Windows drive letters or colon stream syntax."
    );
  }

  if (canonicalPath.startsWith("/") || canonicalPath.startsWith("\\")) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must be repository-relative, not an absolute filesystem path."
    );
  }

  if (canonicalPath.endsWith("/") || canonicalPath.endsWith("\\")) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      "Whitelist file path must reference a file, not end with a directory separator."
    );
  }

  let normalized = canonicalPath.replaceAll("\\", "/");
  while (normalized.startsWith("./")) {
    normalized = normalized.slice(2);
  }

  if (normalized.length === 0 || normalized === ".") {
    throw new TaskGraphError("INVALID_WHITELIST_PATH", "Whitelist file path must reference a file.");
  }

  const segments = normalized.split("/");
  for (const segment of segments) {
    if (segment.length === 0) {
      throw new TaskGraphError(
        "INVALID_WHITELIST_PATH",
        "Whitelist file path must not contain empty path segments."
      );
    }
    if (segment !== segment.trim()) {
      throw new TaskGraphError(
        "INVALID_WHITELIST_PATH",
        "Whitelist file path segments must not have leading or trailing whitespace."
      );
    }
    if (segment === "." || segment === "..") {
      throw new TaskGraphError(
        "INVALID_WHITELIST_PATH",
        "Whitelist file path must not contain '.' or '..' traversal segments."
      );
    }
    if (segment.endsWith(".")) {
      throw new TaskGraphError(
        "INVALID_WHITELIST_PATH",
        `Whitelist file path segment "${segment}" must not end with a trailing dot.`
      );
    }
    const dotIdx = segment.indexOf(".");
    const baseName = dotIdx >= 0 ? segment.slice(0, dotIdx) : segment;
    if (WINDOWS_RESERVED_DEVICE_NAME_RE.test(baseName)) {
      throw new TaskGraphError(
        "INVALID_WHITELIST_PATH",
        `Whitelist file path contains reserved DOS device name "${segment}".`
      );
    }
  }

  if (normalized.length > MAX_WHITELIST_PATH_LEN) {
    throw new TaskGraphError(
      "INVALID_WHITELIST_PATH",
      `Whitelist file path exceeds maximum length of ${MAX_WHITELIST_PATH_LEN} characters.`
    );
  }

  return normalized;
}

function sanitizeVerificationGate(rawGate: string, taskId: string): string {
  if (typeof rawGate !== "string" || rawGate.trim().length === 0) {
    throw new TaskGraphError(
      "UNSAFE_VERIFICATION_GATE",
      `Task ${taskId} verification gate must not be empty or whitespace-only.`
    );
  }
  if (UNSAFE_GATE_SYNTAX_RE.test(rawGate)) {
    throw new TaskGraphError(
      "UNSAFE_VERIFICATION_GATE",
      `Task ${taskId} verification gate must not contain template or shell interpolation syntax ('{{', '}}', '\${', '\$(').`
    );
  }
  if (UNSAFE_GATE_CHAR_RE.test(rawGate)) {
    throw new TaskGraphError(
      "UNSAFE_VERIFICATION_GATE",
      `Task ${taskId} verification gate must not contain control characters, newlines, or Unicode line separators.`
    );
  }

  const sanitized = sanitizeMarkdownText(rawGate, 200);
  if (sanitized.length === 0 || UNSAFE_GATE_SYNTAX_RE.test(sanitized)) {
    throw new TaskGraphError(
      "UNSAFE_VERIFICATION_GATE",
      `Task ${taskId} verification gate is empty or unsafe after sanitization.`
    );
  }
  return sanitized;
}

interface CategoryTaskProfile {
  readonly setupTitle: string;
  readonly setupFiles: readonly string[];
  readonly setupGates: readonly string[];
  readonly implDir: string;
  readonly implExt: string;
  readonly testDir: string;
  readonly testExt: string;
  readonly implGate: string;
  readonly verifyTitle: string;
  readonly verifyFiles: readonly string[];
  readonly verifyGates: readonly string[];
}

const CATEGORY_TASK_PROFILES: Record<UniversalCategory, CategoryTaskProfile> = {
  standalone_apps: {
    setupTitle: "Scaffold Standalone App Bootstrap & Dependency Lock",
    setupFiles: ["package.json", "src/bootstrap.ts"],
    setupGates: ["Verify lockfile matches manifestHash and standalone build exits with status 0"],
    implDir: "src/features",
    implExt: "ts",
    testDir: "tests/unit",
    testExt: "test.ts",
    implGate: "Run module unit tests and strict typecheck with 0 errors",
    verifyTitle: "Run Standalone App End-to-End Conformance Verification",
    verifyFiles: ["tests/integration/conformance.test.ts"],
    verifyGates: ["Execute full offline integration and regression test suite with exit status 0"]
  },
  game_engines_mods_ugc: {
    setupTitle: "Scaffold Game Mod Entrypoint & Server/Client Manifest Split",
    setupFiles: ["fabric.mod.json", "src/main/java/mod/ModInit.java"],
    setupGates: [
      "Verify mod manifest metadata, server/client entrypoint split, and deterministic build"
    ],
    implDir: "src/main/java/mod/features",
    implExt: "java",
    testDir: "src/test/java/mod",
    testExt: "Test.java",
    implGate: "Verify tick-thread safety and server-side packet schema unit tests pass",
    verifyTitle: "Run Headless Game Tick & Mod Conformance Verification",
    verifyFiles: ["src/test/java/mod/ModConformanceTest.java"],
    verifyGates: [
      "Execute headless simulation tick and server packet conformance suite with 0 failures"
    ]
  },
  creative_dcc_plugins: {
    setupTitle: "Scaffold Creative DCC Plugin Manifest & Worker Bootstrap",
    setupFiles: ["blender_manifest.toml", "src/__init__.py"],
    setupGates: ["Verify host DCC API version pin and non-blocking worker thread registration"],
    implDir: "src/operators",
    implExt: "py",
    testDir: "tests/operators",
    testExt: "test.py",
    implGate: "Verify off-thread operator execution and schema unit tests pass",
    verifyTitle: "Run Headless DCC Host Compatibility & Conformance Verification",
    verifyFiles: ["tests/integration/dcc_conformance_test.py"],
    verifyGates: [
      "Execute headless DCC API compatibility and memory-bound conformance suite with exit status 0"
    ]
  },
  browser_ide_extensions: {
    setupTitle: "Scaffold Extension Manifest, CSP & Background Entrypoint",
    setupFiles: ["manifest.json", "src/background.ts"],
    setupGates: ["Verify least-privilege manifest permissions, strict CSP, and extension build"],
    implDir: "src/extension",
    implExt: "ts",
    testDir: "tests/extension",
    testExt: "test.ts",
    implGate: "Verify cross-context message schema validation and unit tests pass",
    verifyTitle: "Run Extension Permission & Cross-Context Conformance Verification",
    verifyFiles: ["tests/integration/extension-conformance.test.ts"],
    verifyGates: [
      "Validate manifest permission bounds, CSP rules, and integration test suite with 0 errors"
    ]
  },
  bots_automation: {
    setupTitle: "Scaffold Automation Runner & Rate-Limit Configuration",
    setupFiles: ["src/bot.ts", "config/workflow.json"],
    setupGates: ["Verify idempotent runner config, bounded retry/rate budgets, and clean build"],
    implDir: "src/workflows",
    implExt: "ts",
    testDir: "tests/workflows",
    testExt: "test.ts",
    implGate: "Verify idempotency and signature verification unit tests pass",
    verifyTitle: "Run Non-Interactive Automation Dry-Run & Conformance Verification",
    verifyFiles: ["tests/integration/automation-conformance.test.ts"],
    verifyGates: [
      "Execute non-interactive dry-run workflow and webhook verification suite with exit status 0"
    ]
  },
  ai_agents_ml: {
    setupTitle: "Scaffold Agent Runtime & Tool Allowlist Boundary",
    setupFiles: ["src/agent.ts", "config/tool-allowlist.json"],
    setupGates: ["Verify tool allowlist schema, prompt isolation, and deterministic build"],
    implDir: "src/agent",
    implExt: "ts",
    testDir: "tests/agent",
    testExt: "test.ts",
    implGate: "Verify structured output schema and tool-gating unit tests pass",
    verifyTitle: "Run Offline Adversarial Agent Evals & Conformance Verification",
    verifyFiles: ["tests/integration/agent-evals.test.ts"],
    verifyGates: [
      "Execute offline prompt-injection boundary evals and integration suite with 0 failures"
    ]
  },
  cloud_infra_libraries: {
    setupTitle: "Scaffold Cloud/Library Contract Exports & Egress Policy",
    setupFiles: ["infra/main.tf", "src/index.ts"],
    setupGates: ["Verify public contract boundary exports, egress allowlist, and clean build"],
    implDir: "src/lib",
    implExt: "ts",
    testDir: "tests/lib",
    testExt: "test.ts",
    implGate: "Verify strict public contract tests and typecheck pass",
    verifyTitle: "Run Cloud/Library Contract & Static Hygiene Conformance Verification",
    verifyFiles: ["tests/integration/contract-conformance.test.ts"],
    verifyGates: [
      "Execute offline contract regression tests and static hygiene audit with exit status 0"
    ]
  },
  hardware_embedded_iot: {
    setupTitle: "Scaffold Firmware Watchdog, Static Pools & Build Config",
    setupFiles: ["platformio.ini", "firmware/src/main.cpp"],
    setupGates: [
      "Verify static memory bounds, hardware watchdog defaults, and deterministic firmware build"
    ],
    implDir: "firmware/src/modules",
    implExt: "cpp",
    testDir: "firmware/test",
    testExt: "test.cpp",
    implGate: "Verify ISR-safe bounded allocation and HAL unit tests pass",
    verifyTitle: "Run Hardware-Abstraction & Firmware Integrity Conformance Verification",
    verifyFiles: ["firmware/test/conformance.test.cpp"],
    verifyGates: [
      "Execute host HAL conformance tests and firmware image checksum check with exit status 0"
    ]
  }
};

function slugifyTitle(title: string): string {
  const lower = title.toLowerCase();
  let slug = "";
  let prevDash = false;
  for (let i = 0; i < lower.length && slug.length < 32; i += 1) {
    const code = lower.charCodeAt(i);
    const isAlphaNum = (code >= 48 && code <= 57) || (code >= 97 && code <= 122);
    if (isAlphaNum) {
      slug += lower[i] ?? "";
      prevDash = false;
    } else if (!prevDash && slug.length > 0) {
      slug += "-";
      prevDash = true;
    }
  }
  const trimmed = slug.replace(/^-+|-+$/g, "");
  return trimmed.length > 0 ? trimmed : "spec";
}

function buildRequirementTaskDescription(req: EarsRequirement): string {
  switch (req.delta) {
    case "ADDED":
      return sanitizeMarkdownText(`Implement new ${req.title} (${req.id}): ${req.statement}`, 400);
    case "MODIFIED":
      return sanitizeMarkdownText(
        `Modify existing ${req.title} (${req.id}) from previous behavior (${req.previousBehavior ?? "legacy"}): ${req.statement}`,
        400
      );
    case "REMOVED": {
      const migration =
        req.migrationPath !== undefined ? ` and migrate via ${req.migrationPath}` : "";
      return sanitizeMarkdownText(
        `Remove deprecated ${req.title} (${req.id}) (${req.removalReason ?? "obsolete"})${migration}: ${req.statement}`,
        400
      );
    }
  }
}

function synthesizeWebMilestoneTasks(blueprint: BlueprintContract): MicroTaskInput[] {
  const sortedReqs = [...blueprint.requirements].sort((a, b) => compareUtf16(a.id, b.id));
  const allReqIds = sortedReqs.map((r) => r.id);
  const firstReqId = allReqIds[0] ?? "REQ-001";
  const craftReq =
    sortedReqs.find((r) => r.category === "visual-craft" || /motion|choreograph|asset|archetype/i.test(r.title)) ??
    sortedReqs[0];
  const securityReq =
    sortedReqs.find((r) => r.category === "owasp-security" || r.category === "security" || /owasp|security|header/i.test(r.title)) ??
    sortedReqs[sortedReqs.length - 1];
  const craftReqId = craftReq?.id ?? firstReqId;
  const securityReqId = securityReq?.id ?? firstReqId;
  const stackSummary = blueprint.stackLock
    .slice(0, 3)
    .map((s) => `${s.name}@${s.resolvedVersion}`)
    .join(", ");

  const assetWhitelistRaw = (blueprint.visualAssetPlan ?? [])
    .map((asset) => asset.path)
    .slice(0, MAX_TASK_FILES);
  const assetWhitelist =
    assetWhitelistRaw.length > 0
      ? assetWhitelistRaw
      : [
          "public/svg/brand-mark.svg",
          "public/lottie/stage-motion.json",
          "public/frames/stage-001.webp"
        ];

  const synthesized: MicroTaskInput[] = [
    {
      id: "TASK-001",
      title: "Milestone 1: Design System Tokens & Layout Shell",
      description: sanitizeMarkdownText(
        `Initialize ${blueprint.mode} web design tokens, typography scale, and layout shell locked to manifest ${blueprint.manifestHash.slice(0, 12)}${stackSummary.length > 0 ? ` (${stackSummary})` : ""}.`,
        400
      ),
      stage: "setup",
      requirementIds: allReqIds,
      dependsOn: [],
      fileWhitelist: ["package.json", "src/app/layout.tsx", "src/styles/tokens.css"],
      verificationGates: [
        "Verify lockfile matches manifestHash and design system tokens build with exit status 0"
      ],
      estimatedMinutes: 15
    },
    {
      id: "TASK-002",
      title: "Milestone 1: Bespoke public/ Visual Assets (SVG, Lottie, WebP)",
      description: sanitizeMarkdownText(
        `Author custom SVG, Lottie JSON, and WebP scroll-frame assets under public/ per visualAssetPlan with zero 2D floating-dot particle loops.`,
        400
      ),
      stage: "foundational",
      requirementIds: [craftReqId],
      dependsOn: ["TASK-001"],
      fileWhitelist: assetWhitelist,
      verificationGates: [
        "Verify all planned public/ visual assets exist and render without banned particle loops"
      ],
      estimatedMinutes: 20
    },
    {
      id: "TASK-003",
      title: "Milestone 2: Pinned & Interactive Hero Choreography",
      description: sanitizeMarkdownText(
        `Implement pinned/scrubbed hero stage choreography (${blueprint.visualArchetype ?? "product-stage"}) with GSAP/Lenis/Motion triggers and prefers-reduced-motion support.`,
        400
      ),
      stage: "implementation",
      requirementIds: [craftReqId],
      dependsOn: ["TASK-002"],
      fileWhitelist: [
        "src/components/hero/HeroStage.tsx",
        "src/lib/motion/choreography.ts",
        "tests/unit/hero-choreography.test.ts"
      ],
      verificationGates: [
        "Verify hero choreography triggers, reduced-motion fallback, and hero unit tests pass"
      ],
      estimatedMinutes: 25
    },
    {
      id: "TASK-004",
      title: "Milestone 3: Deep Case-Study & Interactive Views",
      description: sanitizeMarkdownText(
        "Build deep case-study chapters, interactive inspection views, and verified real or opted-in showcase content.",
        400
      ),
      stage: "implementation",
      requirementIds: [firstReqId],
      dependsOn: ["TASK-003"],
      fileWhitelist: [
        "src/components/views/CaseStudyView.tsx",
        "src/data/showcase-content.ts",
        "tests/unit/showcase-views.test.ts"
      ],
      verificationGates: [
        "Verify deep case-study and interactive view navigation, responsiveness, and unit tests pass"
      ],
      estimatedMinutes: 25
    }
  ];

  const m3TaskIds: string[] = ["TASK-004"];
  let nextSeq = 5;
  for (const req of sortedReqs) {
    if (req.id === firstReqId || req.id === craftReqId || req.id === securityReqId) {
      continue;
    }
    const taskId = formatTaskId(nextSeq);
    nextSeq += 1;
    m3TaskIds.push(taskId);
    const slug = `${req.id.toLowerCase()}-${slugifyTitle(req.title)}`;
    synthesized.push({
      id: taskId,
      title: sanitizeMarkdownText(`Milestone 3: [${req.delta}] ${req.title}`, 120),
      description: buildRequirementTaskDescription(req),
      stage: "implementation",
      requirementIds: [req.id],
      dependsOn: ["TASK-003"],
      fileWhitelist: [`src/features/${slug}.ts`, `tests/unit/${slug}.test.ts`],
      verificationGates: [req.verificationOracle, "Run module unit tests and strict typecheck with 0 errors"],
      estimatedMinutes: 15
    });
  }

  let securityDeps: readonly string[] = m3TaskIds;
  if (m3TaskIds.length > MAX_TASK_DEPS) {
    const batchIds: string[] = [];
    const totalBatches = Math.ceil(m3TaskIds.length / MAX_TASK_DEPS);
    for (let batchIdx = 1; batchIdx <= totalBatches; batchIdx += 1) {
      const start = (batchIdx - 1) * MAX_TASK_DEPS;
      const end = Math.min(start + MAX_TASK_DEPS, m3TaskIds.length);
      const batchTaskId = formatTaskId(nextSeq);
      nextSeq += 1;
      batchIds.push(batchTaskId);
      synthesized.push({
        id: batchTaskId,
        title: sanitizeMarkdownText(`Milestone 3 Batch ${batchIdx} Verification`, 120),
        description: `Verify Milestone 3 vertical slices batch ${batchIdx}.`,
        stage: "verification",
        requirementIds: [firstReqId],
        dependsOn: m3TaskIds.slice(start, end),
        fileWhitelist: [`tests/unit/milestone3-batch-${batchIdx}.test.ts`],
        verificationGates: ["Run Milestone 3 batch unit tests with exit status 0"],
        estimatedMinutes: 15
      });
    }
    securityDeps = batchIds;
  }

  const securityTaskId = formatTaskId(nextSeq);
  nextSeq += 1;
  synthesized.push({
    id: securityTaskId,
    title: "Milestone 4: OWASP Security Hardening & Input Validation",
    description:
      "Enforce Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, server-side schema validation, rate-limiting/honeypot, rel=noopener noreferrer, DOM sanitization, and zero exposed client secrets.",
    stage: "verification",
    requirementIds: [securityReqId],
    dependsOn: [...securityDeps],
    fileWhitelist: [
      "src/lib/security/headers.ts",
      "src/lib/security/validation.ts",
      "tests/unit/security-hardening.test.ts"
    ],
    verificationGates: [
      "Verify OWASP security headers, Zod input validation, rate-limit/honeypot, link attributes, and zero NEXT_PUBLIC_* secrets"
    ],
    estimatedMinutes: 20
  });

  const finalVerifyId = formatTaskId(nextSeq);
  synthesized.push({
    id: finalVerifyId,
    title: "Milestone 4: End-to-End Web Conformance & Security Tests",
    description: sanitizeMarkdownText(
      `Execute full conformance, visual layout, security, and regression tests across ${sortedReqs.length} EARS requirement(s) for blueprint ${blueprint.blueprintHash.slice(0, 12)}.`,
      400
    ),
    stage: "verification",
    requirementIds: allReqIds,
    dependsOn: [securityTaskId],
    fileWhitelist: ["tests/integration/conformance.test.ts"],
    verificationGates: [
      "Execute full offline security, layout, and integration test suite with exit status 0"
    ],
    estimatedMinutes: 15
  });

  return synthesized;
}

function synthesizeTasksFromBlueprint(
  project: ProjectState,
  blueprint: BlueprintContract
): MicroTaskInput[] {
  if (isMultiMilestoneWebBuild(project, blueprint)) {
    return synthesizeWebMilestoneTasks(blueprint);
  }
  const primaryCategory = blueprint.categories[0] ?? "standalone_apps";
  const profile = CATEGORY_TASK_PROFILES[primaryCategory];
  const sortedReqs = [...blueprint.requirements].sort((a, b) => compareUtf16(a.id, b.id));
  const allReqIds = sortedReqs.map((r) => r.id);
  const stackSummary = blueprint.stackLock
    .slice(0, 3)
    .map((s) => `${s.name}@${s.resolvedVersion}`)
    .join(", ");

  const synthesized: MicroTaskInput[] = [
    {
      id: "TASK-001",
      title: sanitizeMarkdownText(`${profile.setupTitle}`, 120),
      description: sanitizeMarkdownText(
        `Initialize ${blueprint.mode} project scaffolding for ${blueprint.categories.join(", ")} locked to manifest ${blueprint.manifestHash.slice(0, 12)}${stackSummary.length > 0 ? ` (${stackSummary})` : ""}.`,
        400
      ),
      stage: "setup",
      requirementIds: allReqIds,
      dependsOn: [],
      fileWhitelist: [...profile.setupFiles],
      verificationGates: [...profile.setupGates],
      estimatedMinutes: 15
    }
  ];

  const implTaskIds: string[] = [];
  for (let i = 0; i < sortedReqs.length; i += 1) {
    const req = sortedReqs[i];
    if (req === undefined) {
      continue;
    }
    const taskId = formatTaskId(i + 2);
    implTaskIds.push(taskId);
    const slug = `${req.id.toLowerCase()}-${slugifyTitle(req.title)}`;
    const implPath = `${profile.implDir}/${slug}.${profile.implExt}`;
    const testPath = `${profile.testDir}/${slug}.${profile.testExt}`;

    synthesized.push({
      id: taskId,
      title: sanitizeMarkdownText(`[${req.delta}] ${req.title}`, 120),
      description: buildRequirementTaskDescription(req),
      stage: "implementation",
      requirementIds: [req.id],
      dependsOn: ["TASK-001"],
      fileWhitelist: [implPath, testPath],
      verificationGates: [req.verificationOracle, profile.implGate],
      estimatedMinutes: 15
    });
  }

  let nextTaskSeq = sortedReqs.length + 2;
  let finalVerifyDeps: readonly string[] = implTaskIds;

  if (implTaskIds.length > MAX_TASK_DEPS) {
    const batchVerifyTaskIds: string[] = [];
    const totalBatches = Math.ceil(implTaskIds.length / MAX_TASK_DEPS);
    for (let batchIdx = 1; batchIdx <= totalBatches; batchIdx += 1) {
      const start = (batchIdx - 1) * MAX_TASK_DEPS;
      const end = Math.min(start + MAX_TASK_DEPS, implTaskIds.length);
      const batchImplIds = implTaskIds.slice(start, end);
      const batchReqIds = sortedReqs.slice(start, end).map((r) => r.id);
      const batchTaskId = formatTaskId(nextTaskSeq);
      nextTaskSeq += 1;
      batchVerifyTaskIds.push(batchTaskId);

      const firstReqId = batchReqIds[0] ?? "REQ-001";
      const lastReqId = batchReqIds[batchReqIds.length - 1] ?? firstReqId;
      synthesized.push({
        id: batchTaskId,
        title: sanitizeMarkdownText(
          `Batch ${batchIdx} Verification Checkpoint (${firstReqId}..${lastReqId})`,
          120
        ),
        description: sanitizeMarkdownText(
          `Verify batch ${batchIdx} across ${batchImplIds.length} implementation task(s) covering ${firstReqId}..${lastReqId} for categories [${blueprint.categories.join(", ")}].`,
          400
        ),
        stage: "verification",
        requirementIds: batchReqIds,
        dependsOn: batchImplIds,
        fileWhitelist: [`${profile.testDir}/batch-${batchIdx}.${profile.testExt}`],
        verificationGates: [profile.implGate, ...profile.verifyGates].slice(
          0,
          MAX_VERIFICATION_GATES
        ),
        estimatedMinutes: 15
      });
    }
    finalVerifyDeps = batchVerifyTaskIds;
  }

  const verifyTaskId = formatTaskId(nextTaskSeq);
  synthesized.push({
    id: verifyTaskId,
    title: sanitizeMarkdownText(profile.verifyTitle, 120),
    description: sanitizeMarkdownText(
      `Verify end-to-end conformance across ${sortedReqs.length} EARS requirement(s), categories [${blueprint.categories.join(", ")}], and blueprint ${blueprint.blueprintHash.slice(0, 12)}.`,
      400
    ),
    stage: "verification",
    requirementIds: allReqIds,
    dependsOn: [...finalVerifyDeps],
    fileWhitelist: [...profile.verifyFiles],
    verificationGates: [...profile.verifyGates],
    estimatedMinutes: 15
  });

  return synthesized;
}

interface NormalizedTaskDraft {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly stage: TaskStage;
  readonly requirementIds: readonly string[];
  readonly dependsOn: readonly string[];
  readonly fileWhitelist: readonly string[];
  readonly verificationGates: readonly string[];
  readonly estimatedMinutes: number;
  readonly exclusive: boolean | undefined;
}

function normalizeExplicitTasks(
  rawTasks: readonly MicroTaskInput[],
  requirementMap: ReadonlyMap<string, EarsRequirement>
): NormalizedTaskDraft[] {
  const parsedArray = z.array(MicroTaskInputSchema).min(1).max(MAX_DAG_TASKS).safeParse(rawTasks);
  if (!parsedArray.success) {
    throw new TaskGraphError(
      "INVALID_TASK_INPUT",
      `Task graph input validation failed: ${parsedArray.error.issues.map((i) => `${i.path.join(".") || "tasks"}: ${i.message}`).join("; ")}`
    );
  }

  const items = parsedArray.data;
  const usedIds = new Set<string>();
  for (const item of items) {
    if (item.id !== undefined) {
      if (!TASK_ID_REGEX.test(item.id)) {
        throw new TaskGraphError(
          "INVALID_TASK_INPUT",
          `Invalid task ID "${sanitizeMarkdownText(item.id, 32)}"; expected TASK-001 through TASK-999.`
        );
      }
      if (usedIds.has(item.id)) {
        throw new TaskGraphError(
          "DUPLICATE_TASK_ID",
          `Duplicate task ID "${item.id}" in task graph input.`
        );
      }
      usedIds.add(item.id);
    }
  }

  let nextSeq = 1;
  const allocateNextId = (): string => {
    while (nextSeq <= 999) {
      const candidate = formatTaskId(nextSeq);
      nextSeq += 1;
      if (!usedIds.has(candidate)) {
        usedIds.add(candidate);
        return candidate;
      }
    }
    throw new TaskGraphError("INVALID_TASK_INPUT", "Exhausted task ID range TASK-001..TASK-999.");
  };

  const assignedIds = items.map((item) => item.id ?? allocateNextId());
  const validTaskIdSet = new Set(assignedIds);
  const drafts: NormalizedTaskDraft[] = [];

  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    const id = assignedIds[i];
    if (item === undefined || id === undefined) {
      continue;
    }

    const title = sanitizeMarkdownText(item.title, 120);
    if (title.length === 0) {
      throw new TaskGraphError(
        "INVALID_TASK_INPUT",
        `Task ${id} must have a non-empty sanitized title.`
      );
    }

    const description = sanitizeMarkdownText(item.description, 400);
    if (description.length === 0) {
      throw new TaskGraphError(
        "INVALID_TASK_INPUT",
        `Task ${id} must have a non-empty sanitized description.`
      );
    }

    const reqSet = new Set<string>();
    for (const rawReqId of item.requirementIds) {
      if (!EARS_REQUIREMENT_ID_REGEX.test(rawReqId) || !requirementMap.has(rawReqId)) {
        throw new TaskGraphError(
          "UNKNOWN_REQUIREMENT_REF",
          `Task ${id} references unknown blueprint requirement "${sanitizeMarkdownText(rawReqId, 32)}".`
        );
      }
      reqSet.add(rawReqId);
    }
    const requirementIds = Array.from(reqSet).sort(compareUtf16);
    if (requirementIds.length === 0) {
      throw new TaskGraphError(
        "INVALID_TASK_INPUT",
        `Task ${id} must trace to at least one requirement ID.`
      );
    }

    const depSet = new Set<string>();
    for (const rawDep of item.dependsOn ?? []) {
      if (rawDep === id) {
        throw new TaskGraphError(
          "CYCLIC_DEPENDENCY",
          `Cyclic dependency detected: task ${id} cannot depend on itself.`
        );
      }
      if (!TASK_ID_REGEX.test(rawDep) || !validTaskIdSet.has(rawDep)) {
        throw new TaskGraphError(
          "UNKNOWN_DEPENDENCY",
          `Task ${id} depends on unknown task "${sanitizeMarkdownText(rawDep, 32)}".`
        );
      }
      depSet.add(rawDep);
    }
    const dependsOn = Array.from(depSet).sort(compareUtf16);
    if (dependsOn.length > MAX_TASK_DEPS) {
      throw new TaskGraphError(
        "INVALID_TASK_INPUT",
        `Task ${id} exceeds maximum of ${MAX_TASK_DEPS} dependencies.`
      );
    }

    const fileMap = new Map<string, string>();
    for (const rawFile of item.fileWhitelist) {
      const normalized = normalizeRepoRelativePath(rawFile);
      const lowerKey = normalized.toLowerCase();
      if (!fileMap.has(lowerKey)) {
        fileMap.set(lowerKey, normalized);
      }
    }
    for (const [lowerKey, normalized] of fileMap) {
      for (const prefix of getAncestorPrefixes(lowerKey)) {
        const ancestorPath = fileMap.get(prefix);
        if (ancestorPath !== undefined) {
          throw new TaskGraphError(
            "INVALID_WHITELIST_PATH",
            `Task ${id} fileWhitelist cannot contain both directory path "${ancestorPath}" and nested path "${normalized}".`
          );
        }
      }
    }
    const fileWhitelist = Array.from(fileMap.values()).sort(compareUtf16);
    if (fileWhitelist.length === 0 || fileWhitelist.length > MAX_TASK_FILES) {
      throw new TaskGraphError(
        "INVALID_TASK_INPUT",
        `Task ${id} must specify between 1 and ${MAX_TASK_FILES} valid whitelist paths.`
      );
    }

    const gates: string[] = [];
    const seenGates = new Set<string>();
    for (const rawGate of item.verificationGates) {
      const sanitizedGate = sanitizeVerificationGate(rawGate, id);
      if (!seenGates.has(sanitizedGate)) {
        seenGates.add(sanitizedGate);
        gates.push(sanitizedGate);
      }
    }
    if (gates.length === 0 || gates.length > MAX_VERIFICATION_GATES) {
      throw new TaskGraphError(
        "UNSAFE_VERIFICATION_GATE",
        `Task ${id} must define between 1 and ${MAX_VERIFICATION_GATES} valid verification gates.`
      );
    }

    drafts.push({
      id,
      title,
      description,
      stage: item.stage ?? "implementation",
      requirementIds,
      dependsOn,
      fileWhitelist,
      verificationGates: gates,
      estimatedMinutes: item.estimatedMinutes ?? 15,
      exclusive: item.exclusive
    });
  }

  return drafts;
}

interface MilestoneMatcher {
  readonly name: string;
  readonly matches: (task: MicroTask) => boolean;
}

const WEB_MILESTONE_MATCHERS: readonly MilestoneMatcher[] = [
  {
    name: "Milestone 1 (Design System & public/ Assets)",
    matches: (t) => {
      const text = `${t.title} ${t.description} ${t.fileWhitelist.join(" ")}`.toLowerCase();
      return (
        t.stage === "setup" ||
        t.stage === "foundational" ||
        /\b(?:design[- ]?system|tokens?|layout|public\/|assets?|svg|lottie|webp)\b/i.test(text)
      );
    }
  },
  {
    name: "Milestone 2 (Pinned/Interactive Hero Choreography)",
    matches: (t) => {
      const text = `${t.title} ${t.description} ${t.fileWhitelist.join(" ")}`.toLowerCase();
      return (
        t.stage === "implementation" &&
        /\b(?:hero|choreograph|pinned|stage|motion|scroll|gsap|lenis|lottie)\b/i.test(text)
      );
    }
  },
  {
    name: "Milestone 3 (Deep Case-Study / Interactive Views)",
    matches: (t) => {
      const text = `${t.title} ${t.description} ${t.fileWhitelist.join(" ")}`.toLowerCase();
      return (
        t.stage === "implementation" &&
        /\b(?:case[- ]?stud(?:y|ies)|interactive|views?|details?|showcase|explorer|lab|projects?|sections?|pages?)\b/i.test(
          text
        )
      );
    }
  },
  {
    name: "Milestone 4 (Security Hardening & Tests)",
    matches: (t) => {
      const text = `${t.title} ${t.description} ${t.fileWhitelist.join(" ")}`.toLowerCase();
      return (
        t.stage === "verification" ||
        /\b(?:security|owasp|csp|headers?|validation|hardening|tests?|conformance|audit|e2e)\b/i.test(
          text
        )
      );
    }
  }
];

function enforceMultiMilestoneWebDecomposition(
  tasks: readonly MicroTask[],
  waves: readonly TaskWave[]
): void {
  if (tasks.length < 4 || waves.length < 4) {
    throw new TaskGraphError(
      "SHALLOW_BUILD_REJECTED",
      `Standard/high-craft web builds require at least 4 decomposed vertical-slice tasks across 4 waves (Design System & public/ Assets -> Pinned/Interactive Hero Choreography -> Deep Case-Study/Interactive Views -> Security Hardening & Tests); received ${tasks.length} task(s) across ${waves.length} wave(s).`
    );
  }

  const m1Candidates = tasks.filter(WEB_MILESTONE_MATCHERS[0]!.matches);
  const m2Candidates = tasks.filter(WEB_MILESTONE_MATCHERS[1]!.matches);
  const m3Candidates = tasks.filter(WEB_MILESTONE_MATCHERS[2]!.matches);
  const m4Candidates = tasks.filter(WEB_MILESTONE_MATCHERS[3]!.matches);

  const missing: string[] = [];
  if (m1Candidates.length === 0) missing.push(WEB_MILESTONE_MATCHERS[0]!.name);
  if (m2Candidates.length === 0) missing.push(WEB_MILESTONE_MATCHERS[1]!.name);
  if (m3Candidates.length === 0) missing.push(WEB_MILESTONE_MATCHERS[2]!.name);
  if (m4Candidates.length === 0) missing.push(WEB_MILESTONE_MATCHERS[3]!.name);

  if (missing.length > 0) {
    throw new TaskGraphError(
      "SHALLOW_BUILD_REJECTED",
      `Standard/high-craft web builds cannot collapse into a shallow stub; missing decomposed milestone(s): ${missing.join(", ")}.`
    );
  }

  // Verify there exists an ordered 4-milestone vertical-slice progression across distinct waves: w1 < w2 < w3 < w4
  let hasOrderedChain = false;
  for (const t1 of m1Candidates) {
    for (const t2 of m2Candidates) {
      if (t2.id === t1.id || t2.wave <= t1.wave) continue;
      for (const t3 of m3Candidates) {
        if (t3.id === t1.id || t3.id === t2.id || t3.wave <= t2.wave) continue;
        for (const t4 of m4Candidates) {
          if (t4.id === t1.id || t4.id === t2.id || t4.id === t3.id || t4.wave <= t3.wave) {
            continue;
          }
          hasOrderedChain = true;
          break;
        }
        if (hasOrderedChain) break;
      }
      if (hasOrderedChain) break;
    }
    if (hasOrderedChain) break;
  }

  if (!hasOrderedChain) {
    throw new TaskGraphError(
      "SHALLOW_BUILD_REJECTED",
      "Standard/high-craft web builds require strictly ordered waves across all 4 milestones: Design System & public/ Assets -> Pinned/Interactive Hero Choreography -> Deep Case-Study/Interactive Views -> Security Hardening & Tests."
    );
  }
}

function renderTasksMarkdown(params: {
  readonly goal: string;
  readonly projectHandle: string;
  readonly track: BlueprintContract["track"];
  readonly mode: BlueprintContract["mode"];
  readonly categories: readonly UniversalCategory[];
  readonly manifestHash: string;
  readonly blueprintHash: string;
  readonly tasksHash: string;
  readonly isMultiMilestoneWeb: boolean;
  readonly waves: readonly TaskWave[];
  readonly tasksById: ReadonlyMap<string, MicroTask>;
  readonly traceabilityMatrix: readonly TraceabilityRow[];
}): string {
  const lines: string[] = [
    `# Implementation Tasks: ${escapeMarkdownTableCell(params.goal, 160)}`,
    "",
    "| Provenance | Value |",
    "| --- | --- |",
    `| Project Handle | \`${params.projectHandle}\` |`,
    "| Phase | `BUILD` |",
    `| Track | \`${params.track}\` |`,
    `| Mode | \`${params.mode}\` |`,
    `| Categories | \`${params.categories.join(", ")}\` |`,
    `| Manifest Hash | \`${params.manifestHash}\` |`,
    `| Blueprint Hash | \`${params.blueprintHash}\` |`,
    `| Tasks Hash | \`${params.tasksHash}\` |`,
    ""
  ];

  if (params.isMultiMilestoneWeb) {
    const allTasks = Array.from(params.tasksById.values());
    lines.push(
      "## Vertical-Slice Milestones",
      "",
      "| Milestone | Tasks | Waves |",
      "| --- | --- | --- |"
    );
    for (const matcher of WEB_MILESTONE_MATCHERS) {
      const matched = allTasks.filter(matcher.matches);
      const taskIdsLabel = matched.map((t) => t.id).join(", ") || "None";
      const wavesLabel =
        Array.from(new Set(matched.map((t) => `Wave ${t.wave}`))).join(", ") || "None";
      lines.push(`| ${matcher.name} | ${taskIdsLabel} | ${wavesLabel} |`);
    }
    lines.push("");
  }

  lines.push("## Execution Waves", "");

  for (const wave of params.waves) {
    lines.push(
      `### Wave ${wave.wave}${wave.parallelSafe ? " [Parallel Safe]" : " [Sequential]"}`
    );
    lines.push("");
    for (const taskId of wave.taskIds) {
      const task = params.tasksById.get(taskId);
      if (task === undefined) {
        continue;
      }
      const parallelMarker = task.parallelSafe ? " [P]" : "";
      lines.push(
        `- [ ] **${task.id}**${parallelMarker} [${task.stage}] ${escapeMarkdownTableCell(task.title, 120)} -> ${task.requirementIds.join(", ")}`
      );
      lines.push(`  - **Objective:** ${sanitizeMarkdownText(task.description, 400)}`);
      lines.push(`  - **Estimated Minutes:** ${task.estimatedMinutes}`);
      lines.push(
        `  - **Depends On:** ${task.dependsOn.length > 0 ? task.dependsOn.join(", ") : "None"}`
      );
      lines.push(
        `  - **File Whitelist:** ${task.fileWhitelist.map((f) => `\`${sanitizeMarkdownText(f, 240).replaceAll("`", "'")}\``).join(", ")}`
      );
      lines.push("  - **Verification Gates:**");
      for (const gate of task.verificationGates) {
        lines.push(`    - ${sanitizeMarkdownText(gate, 200)}`);
      }
    }
    lines.push("");
  }

  lines.push("## Requirements Traceability Matrix", "");
  lines.push("| REQ ID | Delta | Covered By Tasks | Verification Oracle |");
  lines.push("| --- | --- | --- | --- |");
  for (const row of params.traceabilityMatrix) {
    lines.push(
      `| ${row.requirementId} | \`${row.delta}\` | ${row.taskIds.join(", ")} | ${escapeMarkdownTableCell(row.verificationOracle, 300)} |`
    );
  }
  lines.push("");

  return lines.join("\n");
}

/**
 * Deterministically compiles a locked v1 BlueprintContract into a cycle-free, wave-scheduled
 * micro-task DAG (`TaskGraphContract`), canonical `TASKS.json`, and portable `tasks.md`.
 */
export function compileTaskGraph(input: CompileTaskGraphInput): TaskGraphContract {
  const { project } = input;
  if (!isBlueprintContractV1(project.blueprint)) {
    throw new TaskGraphError(
      "LEGACY_BLUEPRINT_UNSUPPORTED",
      "Task graph compilation requires a v1 compiled BlueprintContract; run compile_blueprint first."
    );
  }

  const blueprint = project.blueprint;
  const requirementMap = new Map<string, EarsRequirement>();
  for (const req of blueprint.requirements) {
    requirementMap.set(req.id, req);
  }

  const isMultiMilestoneWeb = isMultiMilestoneWebBuild(project, blueprint);
  const rawInputTasks = input.tasks ?? synthesizeTasksFromBlueprint(project, blueprint);
  const drafts = normalizeExplicitTasks(rawInputTasks, requirementMap);

  const draftById = new Map<string, NormalizedTaskDraft>();
  for (const draft of drafts) {
    draftById.set(draft.id, draft);
  }

  // Bidirectional RTM requirement coverage verification (zero orphans)
  const coveringTasksByReq = new Map<string, Set<string>>();
  for (const req of blueprint.requirements) {
    coveringTasksByReq.set(req.id, new Set<string>());
  }
  for (const draft of drafts) {
    for (const reqId of draft.requirementIds) {
      coveringTasksByReq.get(reqId)?.add(draft.id);
    }
  }

  const uncoveredReqs: string[] = [];
  for (const [reqId, taskSet] of coveringTasksByReq) {
    if (taskSet.size === 0) {
      uncoveredReqs.push(reqId);
    }
  }
  if (uncoveredReqs.length > 0) {
    uncoveredReqs.sort(compareUtf16);
    throw new TaskGraphError(
      "UNCOVERED_REQUIREMENTS",
      `Blueprint requirements not covered by any task: ${uncoveredReqs.join(", ")}`
    );
  }

  // Wave-level Kahn's BFS with deterministic UTF-16 tie-breaking
  const indegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const draft of drafts) {
    indegree.set(draft.id, draft.dependsOn.length);
    dependents.set(draft.id, []);
  }
  for (const draft of drafts) {
    for (const dep of draft.dependsOn) {
      dependents.get(dep)?.push(draft.id);
    }
  }

  let frontier = drafts
    .filter((d) => (indegree.get(d.id) ?? 0) === 0)
    .map((d) => d.id)
    .sort(compareUtf16);

  const topologicalOrder: string[] = [];
  const visited = new Set<string>();
  const rawWaveBuckets: Array<{ readonly wave: number; readonly taskIds: readonly string[] }> = [];
  let waveIndex = 0;

  while (frontier.length > 0) {
    rawWaveBuckets.push({ wave: waveIndex, taskIds: frontier });
    const nextFrontierSet = new Set<string>();

    for (const taskId of frontier) {
      topologicalOrder.push(taskId);
      visited.add(taskId);
      for (const nextId of dependents.get(taskId) ?? []) {
        const nextDegree = (indegree.get(nextId) ?? 0) - 1;
        indegree.set(nextId, nextDegree);
        if (nextDegree === 0) {
          nextFrontierSet.add(nextId);
        }
      }
    }

    frontier = Array.from(nextFrontierSet).sort(compareUtf16);
    waveIndex += 1;
  }

  if (topologicalOrder.length < drafts.length) {
    const cyclicIds = drafts
      .filter((d) => !visited.has(d.id))
      .map((d) => d.id)
      .sort(compareUtf16);
    throw new TaskGraphError(
      "CYCLIC_DEPENDENCY",
      `Cyclic dependency detected involving tasks: ${cyclicIds.join(", ")}`
    );
  }

  // Case-insensitive same-wave file-ownership conflict enforcement + compiled MicroTask assembly
  const compiledTasks: MicroTask[] = [];
  const tasksById = new Map<string, MicroTask>();
  const waves: TaskWave[] = [];

  for (const bucket of rawWaveBuckets) {
    if (bucket.taskIds.length >= 2) {
      const waveFileOwners = new Map<string, string>();
      const waveDirPrefixes = new Map<string, string>();
      for (const taskId of bucket.taskIds) {
        const draft = draftById.get(taskId);
        if (draft === undefined) {
          continue;
        }
        for (const filePath of draft.fileWhitelist) {
          const lowerKey = filePath.toLowerCase();
          const prevOwner = waveFileOwners.get(lowerKey);
          if (prevOwner !== undefined) {
            throw new TaskGraphError(
              "FILE_OWNERSHIP_CONFLICT",
              `Parallel wave ${bucket.wave} tasks ${prevOwner} and ${taskId} overlap on file '${filePath}'; add an explicit dependsOn edge to serialize writes.`
            );
          }
          const prevDirUser = waveDirPrefixes.get(lowerKey);
          if (prevDirUser !== undefined) {
            throw new TaskGraphError(
              "FILE_OWNERSHIP_CONFLICT",
              `Parallel wave ${bucket.wave} tasks ${prevDirUser} and ${taskId} conflict on path prefix '${filePath}'; add an explicit dependsOn edge to serialize writes.`
            );
          }
          const prefixes = getAncestorPrefixes(lowerKey);
          for (const prefix of prefixes) {
            const ancestorOwner = waveFileOwners.get(prefix);
            if (ancestorOwner !== undefined) {
              throw new TaskGraphError(
                "FILE_OWNERSHIP_CONFLICT",
                `Parallel wave ${bucket.wave} tasks ${ancestorOwner} and ${taskId} conflict on ancestor path '${prefix}' vs '${filePath}'; add an explicit dependsOn edge to serialize writes.`
              );
            }
          }
          waveFileOwners.set(lowerKey, taskId);
          for (const prefix of prefixes) {
            if (!waveDirPrefixes.has(prefix)) {
              waveDirPrefixes.set(prefix, taskId);
            }
          }
        }
      }
    }

    const waveTasksDrafts: NormalizedTaskDraft[] = [];
    for (const taskId of bucket.taskIds) {
      const draft = draftById.get(taskId);
      if (draft !== undefined) {
        waveTasksDrafts.push(draft);
      }
    }
    const waveParallelSafe =
      bucket.taskIds.length >= 2 && waveTasksDrafts.every((d) => d.exclusive !== true);

    for (const draft of waveTasksDrafts) {
      const compiledTask: MicroTask = {
        id: draft.id,
        title: draft.title,
        description: draft.description,
        stage: draft.stage,
        requirementIds: [...draft.requirementIds],
        dependsOn: [...draft.dependsOn],
        fileWhitelist: [...draft.fileWhitelist],
        verificationGates: [...draft.verificationGates],
        estimatedMinutes: draft.estimatedMinutes,
        wave: bucket.wave,
        parallelSafe: waveParallelSafe,
        ...(draft.exclusive !== undefined ? { exclusive: draft.exclusive } : {})
      };
      compiledTasks.push(compiledTask);
      tasksById.set(compiledTask.id, compiledTask);
    }

    waves.push({
      wave: bucket.wave,
      taskIds: [...bucket.taskIds],
      parallelSafe: waveParallelSafe
    });
  }

  if (isMultiMilestoneWeb) {
    enforceMultiMilestoneWebDecomposition(compiledTasks, waves);
  }

  const sortedRequirements = [...blueprint.requirements].sort((a, b) =>
    compareUtf16(a.id, b.id)
  );
  const traceabilityMatrix: TraceabilityRow[] = sortedRequirements.map((req) => ({
    requirementId: req.id,
    delta: req.delta,
    taskIds: Array.from(coveringTasksByReq.get(req.id) ?? []).sort(compareUtf16),
    verificationOracle: sanitizeMarkdownText(req.verificationOracle, 300)
  }));

  const structuralPayload = {
    schemaVersion: 1 as const,
    projectHandle: project.projectHandle,
    track: blueprint.track,
    mode: blueprint.mode,
    manifestHash: blueprint.manifestHash,
    blueprintHash: blueprint.blueprintHash,
    categories: [...blueprint.categories],
    waves,
    topologicalOrder,
    tasks: compiledTasks,
    traceabilityMatrix
  };

  const tasksHash = sha256CanonicalJson(structuralPayload);
  const tasksJson = canonicalizeJson({
    ...structuralPayload,
    tasksHash
  });

  const tasksMarkdown = renderTasksMarkdown({
    goal: project.decode.goal,
    projectHandle: project.projectHandle,
    track: blueprint.track,
    mode: blueprint.mode,
    categories: blueprint.categories,
    manifestHash: blueprint.manifestHash,
    blueprintHash: blueprint.blueprintHash,
    tasksHash,
    isMultiMilestoneWeb,
    waves,
    tasksById,
    traceabilityMatrix
  });

  const compiledAt = (input.now ?? new Date()).toISOString();

  return TaskGraphContractSchema.parse({
    ...structuralPayload,
    tasksHash,
    compiledAt,
    tasksJson,
    tasksMarkdown
  });
}
