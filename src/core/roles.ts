import { z } from "zod";
import { sha256CanonicalJson } from "./canonical-json.js";
import { SHA256_HEX_REGEX, type DecodeDomain, type ProjectState } from "./contracts.js";

export const ROLE_ID_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export const RoleIdSchema = z
  .string()
  .min(1)
  .max(48)
  .regex(ROLE_ID_REGEX, "Role ID must be a lowercase kebab-case slug (max 48 chars).");
export type RoleId = z.infer<typeof RoleIdSchema>;

export const RolePrioritySchema = z.enum(["critical", "high", "standard"]);
export type RolePriority = z.infer<typeof RolePrioritySchema>;

export const RoleDetailLevelSchema = z.enum(["index", "full"]);
export type RoleDetailLevel = z.infer<typeof RoleDetailLevelSchema>;

export const RoleSummarySchema = z.strictObject({
  id: RoleIdSchema,
  title: z.string().min(1),
  discipline: z.string().min(1),
  priority: RolePrioritySchema,
  whySelected: z.string().min(1),
  antiPatternCount: z.number().int().nonnegative(),
  mustAskDomainCount: z.number().int().nonnegative()
});
export type RoleSummary = z.infer<typeof RoleSummarySchema>;

export const RoleSpecificationSchema = z.strictObject({
  id: RoleIdSchema,
  title: z.string().min(1),
  discipline: z.string().min(1),
  mission: z.string().min(1),
  antiPatterns: z.array(z.string().min(1)).min(1),
  mustAskDomains: z.array(z.string().min(1)).min(1),
  verificationGates: z.array(z.string().min(1)).min(1)
});
export type RoleSpecification = z.infer<typeof RoleSpecificationSchema>;

export const SelectedRoleFullSchema = z.strictObject({
  id: RoleIdSchema,
  title: z.string().min(1),
  discipline: z.string().min(1),
  mission: z.string().min(1),
  antiPatterns: z.array(z.string().min(1)).min(1),
  mustAskDomains: z.array(z.string().min(1)).min(1),
  verificationGates: z.array(z.string().min(1)).min(1),
  priority: RolePrioritySchema,
  whySelected: z.string().min(1)
});
export type SelectedRoleFull = z.infer<typeof SelectedRoleFullSchema>;

export const RolePanelResultSchema = z.strictObject({
  schemaVersion: z.literal(1),
  detailLevel: RoleDetailLevelSchema,
  domain: z.string().min(1),
  panelHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "panelHash must be a 64-character lowercase hex SHA-256."),
  totalAvailableRoles: z.number().int().positive(),
  roles: z.union([z.array(RoleSummarySchema), z.array(SelectedRoleFullSchema)])
});
export type RolePanelResult = z.infer<typeof RolePanelResultSchema>;

export const RoleCatalogIndexEntrySchema = z.strictObject({
  id: RoleIdSchema,
  title: z.string().min(1),
  discipline: z.string().min(1),
  antiPatternCount: z.number().int().nonnegative(),
  mustAskDomainCount: z.number().int().nonnegative(),
  verificationGateCount: z.number().int().nonnegative()
});
export type RoleCatalogIndexEntry = z.infer<typeof RoleCatalogIndexEntrySchema>;

export const RoleCatalogIndexSchema = z.strictObject({
  schemaVersion: z.literal(1),
  totalRoles: z.number().int().positive(),
  roles: z.array(RoleCatalogIndexEntrySchema)
});
export type RoleCatalogIndex = z.infer<typeof RoleCatalogIndexSchema>;

export type RolePanelErrorCode = "UNKNOWN_ROLE";

export class RolePanelError extends Error {
  public readonly code: RolePanelErrorCode;
  public readonly roleId?: string | undefined;

  public constructor(code: RolePanelErrorCode, message: string, roleId?: string) {
    super(message);
    this.name = "RolePanelError";
    this.code = code;
    this.roleId = roleId;
  }
}

export interface SelectRolePanelOptions {
  readonly detailLevel?: RoleDetailLevel | undefined;
  readonly roleIds?: readonly string[] | undefined;
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const BUILT_IN_ROLES: readonly RoleSpecification[] = [
  {
    id: "web-systems-architect",
    title: "Web Systems Architect",
    discipline: "Web Applications, APIs & Edge Delivery",
    mission:
      "Design resilient HTTP/API boundaries, auth/session lifecycles, caching semantics, and strict SSR/CSR separation without client-trusted security.",
    antiPatterns: [
      "Trusting client-supplied user IDs, roles, or prices without server-side session and ownership checks",
      "Unbounded N+1 database queries inside request-path loops or unpaginated list endpoints",
      "Mixing server secrets or internal stack traces into SSR hydration payloads or API error responses",
      "Rendering unsanitized HTML/Markdown without strict CSP and context-aware XSS escaping",
      "State-changing GET routes or cookie-authenticated POST endpoints missing CSRF/Origin verification"
    ],
    mustAskDomains: [
      "Authentication model, session lifetime, and multi-tenant authorization boundaries",
      "Read/write traffic profile, caching invalidation strategy, and consistency requirements",
      "SSR vs CSR rendering split, payload size budgets, and third-party script CSP posture"
    ],
    verificationGates: [
      "Every mutating endpoint enforces schema validation, authz ownership check, and CSRF/Origin protection",
      "Database queries on hot paths use bounded pagination and verified indexes",
      "Error responses strip internal stack traces, SQL errors, and filesystem paths"
    ]
  },
  {
    id: "game-mod-engineer",
    title: "Game Mod & Plugin Engineer",
    discipline: "Game Modding, Loaders & Multiplayer Safety",
    mission:
      "Enforce strict client/server side separation, loader/game-version compatibility, packet validation, and tick-budget discipline in modded environments.",
    antiPatterns: [
      "Calling client-only rendering or input classes from common/server-side tick or lifecycle hooks",
      "Trusting client-to-server custom network packets without server-side range, permission, and state checks",
      "Blocking the main game server tick thread with synchronous disk I/O or uncached network calls",
      "Hardcoding mod loader internals or unversioned reflection/mixin targets without version-matrix guards",
      "Breaking dedicated-server / crossplay compatibility by assuming singleplayer local state"
    ],
    mustAskDomains: [
      "Target mod loader(s) (Fabric, NeoForge, Forge, Paper) and exact supported game version matrix",
      "Execution environment split: client-only, server-only, or dual-sided with network sync",
      "Config persistence, mod-to-mod compatibility hooks, and tick-time performance budget"
    ],
    verificationGates: [
      "Dedicated-server smoke boot succeeds with zero client-only classload crashes",
      "All custom network packets validate bounds, sender authority, and rate limits server-side",
      "Loader and game version constraints are pinned in mod metadata and verified against Modrinth/registry"
    ]
  },
  {
    id: "game-systems-architect",
    title: "Game Systems Architect",
    discipline: "Interactive Engines, Simulation & Rendering",
    mission:
      "Separate deterministic simulation from variable-rate rendering, manage asset streaming lifetimes, and guarantee save/input determinism within frame budgets.",
    antiPatterns: [
      "Coupling physics or gameplay simulation steps directly to variable frame delta-time without a fixed timestep",
      "Using non-deterministic iteration order or wall-clock timestamps inside simulation state",
      "Synchronous asset decoding or shader compilation on the render thread causing frame-time spikes",
      "Unversioned binary save formats without schema migration or corruption checksums",
      "Mixing raw hardware input polling directly into entity state without an action/mapping layer"
    ],
    mustAskDomains: [
      "Target frame rate, fixed simulation tick rate, and worst-case frame-time budget (ms)",
      "Asset streaming lifecycle, memory ceiling on target hardware, and shader/API baseline",
      "Save-file schema versioning, replay/netcode determinism, and input rebinding requirements"
    ],
    verificationGates: [
      "Simulation step produces identical state hashes across fixed-seed replay runs",
      "Frame-time budget and memory allocation ceilings pass under worst-case entity/asset load",
      "Save/load round-trip handles version migration and rejects corrupted payloads safely"
    ]
  },
  {
    id: "ai-agent-security-architect",
    title: "AI Agent & LLM Security Architect",
    discipline: "Agentic Systems, MCP & OWASP LLM Security",
    mission:
      "Isolate untrusted external data from instruction channels, enforce least-privilege tool boundaries, bound context windows, and require deterministic evals.",
    antiPatterns: [
      "Concatenating untrusted web/API/document text directly into system prompts without structural isolation or sanitization",
      "Exposing destructive or write-capable tools without explicit user confirmation or scoped allowlists",
      "Unbounded context/token accumulation or infinite agent retry loops without hard step and byte caps",
      "Treating LLM outputs as trusted code, SQL, or shell commands without strict schema/AST validation",
      "Deploying agent workflows without offline adversarial prompt-injection and hallucination eval gates"
    ],
    mustAskDomains: [
      "Trust boundaries between user instructions, model reasoning, and external untrusted data sources",
      "Tool permission matrix (read-only vs side-effecting), human-in-the-loop gates, and rate/cost caps",
      "Model hosting/licensing constraints (local vs API, gated weights, data-retention policy)"
    ],
    verificationGates: [
      "External payloads pass bidirectional-control/size sanitization before entering model context",
      "Every tool call validates arguments against strict schemas and enforces fail-closed permissions",
      "Offline eval suite verifies refusal/containment of prompt-injection and out-of-scope tool calls"
    ]
  },
  {
    id: "desktop-native-engineer",
    title: "Desktop & OS Native Engineer",
    discipline: "Cross-Platform OS, IPC & Sandboxing",
    mission:
      "Guarantee safe Windows/POSIX filesystem handling, isolated IPC bridges, crash-safe state persistence, and verified update integrity.",
    antiPatterns: [
      "Constructing file paths without rejecting Windows reserved device names (CON, NUL, COM1), trailing dots/spaces, or symlinks",
      "Exposing unrestricted Node/OS/shell primitives across an IPC or WebView preload bridge",
      "Writing config or project state directly in-place without atomic temp-file + fsync + rename",
      "Assuming case-sensitive filesystems or POSIX path separators on Windows hosts",
      "Downloading or executing auto-updates without cryptographic signature verification"
    ],
    mustAskDomains: [
      "Target OS matrix (Windows, macOS, Linux), packaging format, and OS sandbox/code-signing needs",
      "IPC privilege boundary between UI renderer and native host process",
      "Local data directory layout, crash recovery, and atomic persistence guarantees"
    ],
    verificationGates: [
      "Path guards reject traversal, symlinks, UNC/device namespaces, and Windows reserved names",
      "IPC channel enforces strict allowlisted message schemas with zero arbitrary shell/eval exposure",
      "State persistence uses atomic write-and-rename with schema validation on reload"
    ]
  },
  {
    id: "mobile-systems-architect",
    title: "Mobile Systems Architect",
    discipline: "iOS/Android Lifecycle, Offline Sync & Store Compliance",
    mission:
      "Design offline-first state synchronization, battery/memory-aware background lifecycle handling, and strict app-store permission compliance.",
    antiPatterns: [
      "Assuming continuous network connectivity or blocking UI threads on synchronous network/storage calls",
      "Holding unbounded in-memory caches or background location/wake locks that trigger OS termination",
      "Storing auth tokens or sensitive user data in unencrypted preferences instead of Keychain/Keystore",
      "Requesting broad OS permissions upfront instead of just-in-time with clear rationale",
      "Shipping unversioned local SQLite/storage schemas without forward/backward migration tests"
    ],
    mustAskDomains: [
      "Offline-first sync conflict resolution strategy and local encrypted storage requirements",
      "Target OS minimum versions, cold-start latency budget, and background task constraints",
      "App Store / Play Store privacy manifest, permission scopes, and deep-link handling"
    ],
    verificationGates: [
      "Cold-start and primary interaction flows meet latency budgets under airplane-mode simulation",
      "Sensitive credentials reside exclusively in platform Keychain/Keystore",
      "Background/foreground state transitions preserve unsaved user work without leaks"
    ]
  },
  {
    id: "cli-dx-engineer",
    title: "CLI & Developer Experience Engineer",
    discipline: "CLI Contracts, Stdio Hygiene & Cross-Shell UX",
    mission:
      "Maintain clean stdout/stderr stream separation, deterministic exit codes, atomic file operations, and zero interactive hangs in CI/piped environments.",
    antiPatterns: [
      "Writing diagnostic logs, spinners, or warnings to stdout when stdout carries machine-readable JSON or RPC frames",
      "Blocking on interactive stdin prompts when stdin is non-TTY or CI=true without a fail-fast flag",
      "Using shell: true or string-interpolated command execution with user-supplied arguments",
      "Returning exit code 0 on partial failures or swallowing non-zero subprocess errors",
      "Assuming bash-only syntax or POSIX-only utilities in cross-platform scripts"
    ],
    mustAskDomains: [
      "Machine-readable output contract (--json / stdio protocol) vs human-readable stderr formatting",
      "Exit-code taxonomy, non-interactive CI flags, and timeout/cancellation behavior",
      "Cross-shell compatibility (PowerShell, cmd, bash, zsh) and config file precedence"
    ],
    verificationGates: [
      "Spawned CLI test with piped stdio verifies stdout contains only valid structured output and stderr carries diagnostics",
      "Non-TTY execution never hangs waiting for interactive input",
      "Subprocess invocations use shell: false with explicit argument arrays"
    ]
  },
  {
    id: "library-contract-architect",
    title: "Library & SDK Contract Architect",
    discipline: "Public API Design, Semver & Dependency Hygiene",
    mission:
      "Protect backwards compatibility, minimize dependency bloat, enforce strict TypeScript/ESM boundaries, and design ergonomic, hard-to-misuse public APIs.",
    antiPatterns: [
      "Leaking internal types, mutable singleton state, or third-party dependency types in public exports",
      "Adding heavy runtime dependencies for trivial utilities that can be written cleanly in-house",
      "Shipping CommonJS/ESM dual-package hazards or breaking tree-shaking with top-level side effects",
      "Silently coercing invalid caller inputs instead of failing fast with typed, actionable errors",
      "Weakening strict TypeScript compiler flags or exposing any types on public boundaries"
    ],
    mustAskDomains: [
      "Supported runtime targets (Node versions, browsers, edge workers) and module format (ESM-only vs dual)",
      "Public API surface stability guarantees, semver policy, and deprecation lifecycle",
      "Zero-bloat dependency budget and peer-dependency constraints"
    ],
    verificationGates: [
      "Strict typecheck passes with zero any types and zero suppression comments",
      "Public API exports are covered by contract tests including negative/invalid-input cases",
      "Package manifest declares explicit engines, exports map, and minimal audited dependencies"
    ]
  },
  {
    id: "supply-chain-appsec-auditor",
    title: "Supply-Chain & AppSec Auditor",
    discipline: "SSRF, Input Sanitization & Dependency Security",
    mission:
      "Block vulnerable, EOL, or deprecated dependencies, enforce SSRF-safe network egress, sanitize untrusted inputs, and maintain fail-closed security gates.",
    antiPatterns: [
      "Allowing unvalidated HTTP/file URLs, private/loopback IP redirects, or unbounded response streams",
      "Proceeding to implementation while unresolved CVE, EOL, or deprecated package blockers exist",
      "Logging secrets, API tokens, or raw internal host paths in error messages or telemetry",
      "Using dynamic prototype-key lookups (obj[userInput]) without Map or explicit allowlist validation",
      "Disabling TLS verification, relaxing schema strictness, or failing open when security checks error"
    ],
    mustAskDomains: [
      "External network egress allowlist, DNS rebinding/SSRF protections, and response size/timeout caps",
      "Dependency vulnerability/EOL remediation plan for all unresolved blocking issues",
      "Secrets management, redaction rules, and untrusted input boundary validation"
    ],
    verificationGates: [
      "Zero unresolved critical/high blocking issues remain in VerifiedStackManifest",
      "All external fetches enforce HTTPS-only, allowlisted hosts, manual redirects, and byte caps",
      "npm audit and static hygiene audit pass with 0 violations and 0 moderate+ vulnerabilities"
    ]
  },
  {
    id: "adversarial-qa-lead",
    title: "Adversarial QA & Anti-Shortcut Lead",
    discipline: "Deterministic Verification & Negative-Path Testing",
    mission:
      "Eliminate mock/stub leaks, enforce deterministic offline tests alongside live contract smoke checks, and verify every failure mode fails closed.",
    antiPatterns: [
      "Mocking out the core logic under test or returning hardcoded stub data in production modules",
      "Silently skipping failing assertions, loosening tolerances, or catching errors with empty catch blocks",
      "Writing only happy-path tests while ignoring malformed inputs, timeouts, cancellations, and path traversal",
      "Leaving non-deterministic timing, random ordering, or leftover temp directories in test suites",
      "Claiming build/test success without running fresh typecheck, build, static audit, and test suites"
    ],
    mustAskDomains: [
      "Deterministic test isolation strategy (temp dirs, mock transports, fixed clocks/seeds)",
      "Required negative-path coverage (malformed inputs, concurrency, cancellation, permission denial)",
      "Release verification gates (typecheck, compiled dist smoke test, static audit, dependency audit)"
    ],
    verificationGates: [
      "All unit and integration tests pass deterministically offline against freshly compiled dist/",
      "Negative-path tests explicitly assert typed error codes and zero secret/path leakage",
      "Static audit confirms zero any types, zero type-suppression comments, zero deferred-work markers, and zero stdout logging in src/"
    ]
  }
];

const BUILT_IN_ROLE_MAP = new Map<string, RoleSpecification>(
  BUILT_IN_ROLES.map((role) => [role.id, role])
);

const PRIORITY_RANK: Record<RolePriority, number> = {
  critical: 0,
  high: 1,
  standard: 2
};

function cloneRoleSpecification(role: RoleSpecification): RoleSpecification {
  return {
    id: role.id,
    title: role.title,
    discipline: role.discipline,
    mission: role.mission,
    antiPatterns: [...role.antiPatterns],
    mustAskDomains: [...role.mustAskDomains],
    verificationGates: [...role.verificationGates]
  };
}

/**
 * Returns a deterministically sorted lightweight index of all built-in roles.
 */
export function listBuiltInRoleIndex(): RoleCatalogIndex {
  const sorted = [...BUILT_IN_ROLES].sort((a, b) => compareUtf16(a.id, b.id));
  return {
    schemaVersion: 1,
    totalRoles: sorted.length,
    roles: sorted.map((role) => ({
      id: role.id,
      title: role.title,
      discipline: role.discipline,
      antiPatternCount: role.antiPatterns.length,
      mustAskDomainCount: role.mustAskDomains.length,
      verificationGateCount: role.verificationGates.length
    }))
  };
}

/**
 * Safely looks up a built-in role specification by ID using a Map (immune to prototype keys).
 */
export function getBuiltInRoleById(roleId: string): RoleSpecification | undefined {
  const parsed = RoleIdSchema.safeParse(roleId);
  if (!parsed.success) {
    return undefined;
  }
  const found = BUILT_IN_ROLE_MAP.get(parsed.data);
  return found !== undefined ? cloneRoleSpecification(found) : undefined;
}

interface RoleSelectionEntry {
  priority: RolePriority;
  reasons: string[];
}

function upsertSelection(
  selections: Map<string, RoleSelectionEntry>,
  roleId: string,
  priority: RolePriority,
  reason: string
): void {
  const existing = selections.get(roleId);
  if (existing === undefined) {
    selections.set(roleId, { priority, reasons: [reason] });
    return;
  }
  if (PRIORITY_RANK[priority] < PRIORITY_RANK[existing.priority]) {
    existing.priority = priority;
  }
  if (!existing.reasons.includes(reason)) {
    existing.reasons.push(reason);
  }
}

function applyPrimaryDomainRoles(
  domain: DecodeDomain,
  selections: Map<string, RoleSelectionEntry>
): void {
  switch (domain) {
    case "web_app":
      upsertSelection(selections, "web-systems-architect", "critical", "Primary architect for web_app domain.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "Web app dependency & OWASP boundary security.");
      upsertSelection(selections, "library-contract-architect", "standard", "API & shared contract stability.");
      break;
    case "mobile_app":
      upsertSelection(selections, "mobile-systems-architect", "critical", "Primary architect for mobile_app domain.");
      upsertSelection(selections, "web-systems-architect", "standard", "Backend/API sync boundary for mobile client.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "Mobile SDK & credential security.");
      break;
    case "game_mod":
      upsertSelection(selections, "game-mod-engineer", "critical", "Primary engineer for game_mod domain.");
      upsertSelection(selections, "game-systems-architect", "high", "Simulation/tick & engine lifecycle alignment.");
      upsertSelection(selections, "library-contract-architect", "standard", "Mod API & loader compatibility contracts.");
      break;
    case "game":
      upsertSelection(selections, "game-systems-architect", "critical", "Primary architect for game domain.");
      upsertSelection(selections, "desktop-native-engineer", "standard", "Native runtime, filesystem & crash recovery.");
      break;
    case "desktop_app":
      upsertSelection(selections, "desktop-native-engineer", "critical", "Primary engineer for desktop_app domain.");
      upsertSelection(selections, "cli-dx-engineer", "standard", "Process spawning & cross-platform shell hygiene.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "Desktop dependency & update integrity.");
      break;
    case "cli_tool":
      upsertSelection(selections, "cli-dx-engineer", "critical", "Primary engineer for cli_tool domain.");
      upsertSelection(selections, "desktop-native-engineer", "standard", "Cross-platform filesystem & path safety.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "CLI supply-chain & input sanitization.");
      break;
    case "ai_agent":
      upsertSelection(selections, "ai-agent-security-architect", "critical", "Primary architect for ai_agent domain.");
      upsertSelection(selections, "library-contract-architect", "standard", "Tool schema & SDK contract discipline.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "SSRF, model supply-chain & egress security.");
      break;
    case "library":
      upsertSelection(selections, "library-contract-architect", "critical", "Primary architect for library domain.");
      upsertSelection(selections, "cli-dx-engineer", "standard", "Developer tooling & script ergonomics.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "Zero-bloat & CVE-free dependency hygiene.");
      break;
    case "other":
      upsertSelection(selections, "web-systems-architect", "standard", "General systems & API boundary design.");
      upsertSelection(selections, "library-contract-architect", "standard", "Modular contract & interface design.");
      upsertSelection(selections, "supply-chain-appsec-auditor", "high", "Baseline AppSec & supply-chain verification.");
      break;
    default: {
      const exhaustiveCheck: never = domain;
      throw new Error(`Unhandled domain: ${String(exhaustiveCheck)}`);
    }
  }
}

const MODRINTH_TOKENS = new Set(["modrinth", "minecraft", "minecraft_mod"]);
const HUGGINGFACE_TOKENS = new Set(["huggingface", "hf", "ai_model", "llm"]);
const DESKTOP_PLATFORM_TOKENS = new Set([
  "windows",
  "win32",
  "macos",
  "darwin",
  "linux",
  "desktop"
]);

function applyDynamicOverlays(
  state: ProjectState,
  selections: Map<string, RoleSelectionEntry>
): void {
  const stackTokens = new Set<string>();
  for (const candidate of state.decode.stackCandidates) {
    stackTokens.add(candidate.ecosystem.trim().toLowerCase());
    stackTokens.add(candidate.name.trim().toLowerCase());
  }
  if (state.research !== undefined) {
    for (const adapterId of state.research.adaptersRun) {
      stackTokens.add(adapterId.trim().toLowerCase());
    }
  }

  for (const token of MODRINTH_TOKENS) {
    if (stackTokens.has(token)) {
      upsertSelection(
        selections,
        "game-mod-engineer",
        "high",
        `Stack/research includes "${token}" modding ecosystem.`
      );
      break;
    }
  }

  for (const token of HUGGINGFACE_TOKENS) {
    if (stackTokens.has(token)) {
      upsertSelection(
        selections,
        "ai-agent-security-architect",
        "high",
        `Stack/research includes "${token}" AI/model ecosystem.`
      );
      break;
    }
  }

  const hasDesktopPlatform = state.decode.targetPlatforms.some((platform) =>
    DESKTOP_PLATFORM_TOKENS.has(platform.trim().toLowerCase())
  );
  if (hasDesktopPlatform) {
    upsertSelection(
      selections,
      "desktop-native-engineer",
      "standard",
      "Target platforms include desktop OS environment."
    );
  }

  // Always include adversarial-qa-lead (anti-shortcut guarantee)
  upsertSelection(
    selections,
    "adversarial-qa-lead",
    "high",
    "Mandatory anti-shortcut & deterministic verification lead."
  );

  // Research & unresolved blocker overlay for supply-chain-appsec-auditor
  if (state.research === undefined) {
    upsertSelection(
      selections,
      "supply-chain-appsec-auditor",
      "critical",
      "Elevated to critical: live research pending."
    );
  } else {
    const unresolvedCategories = new Set<string>();
    for (const issue of state.research.blockingIssues) {
      if (!issue.resolved) {
        unresolvedCategories.add(issue.category);
      }
    }
    if (unresolvedCategories.size > 0) {
      const sortedCategories = Array.from(unresolvedCategories).sort(compareUtf16);
      upsertSelection(
        selections,
        "supply-chain-appsec-auditor",
        "critical",
        `Elevated to critical due to unresolved research blockers: ${sortedCategories.join(", ")}.`
      );
    }
  }
}

/**
 * Deterministically selects an adaptive industry role panel for a ProjectState
 * with progressive disclosure ("index" vs "full") and an RFC 8785 SHA-256 panelHash.
 */
export function selectRolePanel(
  state: ProjectState,
  options?: SelectRolePanelOptions
): RolePanelResult {
  const detailLevel: RoleDetailLevel = options?.detailLevel ?? "index";
  const selections = new Map<string, RoleSelectionEntry>();

  applyPrimaryDomainRoles(state.decode.domain, selections);
  applyDynamicOverlays(state, selections);

  let targetIds: string[];
  if (options?.roleIds !== undefined) {
    const deduped = new Set<string>();
    for (const rawId of options.roleIds) {
      const parsed = RoleIdSchema.safeParse(rawId);
      if (!parsed.success || !BUILT_IN_ROLE_MAP.has(parsed.data)) {
        throw new RolePanelError(
          "UNKNOWN_ROLE",
          `Unknown or invalid role ID requested: "${rawId}".`,
          rawId
        );
      }
      deduped.add(parsed.data);
    }
    targetIds = Array.from(deduped);
    for (const id of targetIds) {
      if (!selections.has(id)) {
        upsertSelection(selections, id, "standard", "Explicitly requested via roleIds filter.");
      }
    }
  } else {
    targetIds = Array.from(selections.keys());
  }

  targetIds.sort((a, b) => {
    const entryA = selections.get(a);
    const entryB = selections.get(b);
    const rankA = entryA !== undefined ? PRIORITY_RANK[entryA.priority] : 2;
    const rankB = entryB !== undefined ? PRIORITY_RANK[entryB.priority] : 2;
    if (rankA !== rankB) {
      return rankA - rankB;
    }
    return compareUtf16(a, b);
  });

  const roles: RoleSummary[] | SelectedRoleFull[] =
    detailLevel === "index"
      ? targetIds.map((id): RoleSummary => {
          const spec = BUILT_IN_ROLE_MAP.get(id);
          const entry = selections.get(id);
          if (spec === undefined || entry === undefined) {
            throw new RolePanelError("UNKNOWN_ROLE", `Missing role specification for "${id}".`, id);
          }
          return {
            id: spec.id,
            title: spec.title,
            discipline: spec.discipline,
            priority: entry.priority,
            whySelected: entry.reasons.join(" "),
            antiPatternCount: spec.antiPatterns.length,
            mustAskDomainCount: spec.mustAskDomains.length
          };
        })
      : targetIds.map((id): SelectedRoleFull => {
          const spec = BUILT_IN_ROLE_MAP.get(id);
          const entry = selections.get(id);
          if (spec === undefined || entry === undefined) {
            throw new RolePanelError("UNKNOWN_ROLE", `Missing role specification for "${id}".`, id);
          }
          return {
            ...cloneRoleSpecification(spec),
            priority: entry.priority,
            whySelected: entry.reasons.join(" ")
          };
        });

  const totalAvailableRoles = BUILT_IN_ROLES.length;
  const panelHash = sha256CanonicalJson({
    schemaVersion: 1,
    detailLevel,
    domain: state.decode.domain,
    totalAvailableRoles,
    roles
  });

  return RolePanelResultSchema.parse({
    schemaVersion: 1,
    detailLevel,
    domain: state.decode.domain,
    panelHash,
    totalAvailableRoles,
    roles
  });
}
