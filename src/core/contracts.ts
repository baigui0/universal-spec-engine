import { z } from "zod";

export const ENGINE_NAME = "universal-spec-engine";
export const ENGINE_VERSION = "1.1.0";

export const PHASE_ORDER = [
  "DECODE",
  "RESEARCH",
  "INTERROGATE",
  "BLUEPRINT",
  "BUILD"
] as const;

export const PhaseSchema = z.enum(PHASE_ORDER);
export type Phase = z.infer<typeof PhaseSchema>;

export const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export const ProjectHandleSchema = z
  .string()
  .regex(UUID_V4_REGEX, "Project handle must be a lowercase UUIDv4.");
export type ProjectHandle = z.infer<typeof ProjectHandleSchema>;

export const KNOWN_STACK_ECOSYSTEMS = [
  "npm",
  "pypi",
  "maven",
  "cargo",
  "go",
  "nuget",
  "rubygems",
  "pub",
  "packagist",
  "runtime",
  "database",
  "os",
  "framework",
  "language",
  "platform",
  "github",
  "modrinth",
  "huggingface",
  "docs",
  "spec"
] as const;

export const StackCandidateSchema = z.strictObject({
  ecosystem: z.string().trim().min(1),
  name: z.string().trim().min(1),
  version: z.string().trim().min(1).optional()
});
export type StackCandidate = z.infer<typeof StackCandidateSchema>;

export const DecodeDomainSchema = z.enum([
  "web_app",
  "mobile_app",
  "game_mod",
  "game",
  "desktop_app",
  "cli_tool",
  "ai_agent",
  "library",
  "other"
]);
export type DecodeDomain = z.infer<typeof DecodeDomainSchema>;

export const ProjectTrackSchema = z.enum(["quick", "standard", "enterprise"]);
export type ProjectTrack = z.infer<typeof ProjectTrackSchema>;

export const DecodeContractSchema = z.strictObject({
  goal: z.string().trim().min(5),
  domain: DecodeDomainSchema,
  targetPlatforms: z.array(z.string().trim().min(1)).min(1),
  stackCandidates: z.array(StackCandidateSchema),
  track: ProjectTrackSchema.optional(),
  customDocsHosts: z.array(z.string().trim().min(1)).max(20).optional()
});
export type DecodeContract = z.infer<typeof DecodeContractSchema>;

export const BlockingIssueSchema = z.strictObject({
  id: z.string().trim().min(1),
  severity: z.enum(["critical", "high"]),
  category: z.enum(["deprecated", "eol", "vulnerable", "verification_failed"]),
  target: z.string().trim().min(1),
  message: z.string().trim().min(1),
  resolved: z.boolean(),
  resolutionNote: z.string().trim().min(1).optional()
});
export type BlockingIssue = z.infer<typeof BlockingIssueSchema>;

export const BlueprintStackEntrySchema = z.strictObject({
  ecosystem: z.string().trim().min(1).max(64),
  name: z.string().trim().min(1).max(256),
  resolvedVersion: z.string().trim().min(1).max(128),
  license: z.string().trim().min(1).max(128),
  status: z.enum(["verified", "partial", "not_applicable", "failed", "requested"])
});
export type BlueprintStackEntry = z.infer<typeof BlueprintStackEntrySchema>;

export const ResearchContractSchema = z.strictObject({
  manifestHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "manifestHash must be a 64-character lowercase hex SHA-256."),
  verifiedAt: z.iso.datetime(),
  adaptersRun: z.array(z.string().trim().min(1)).min(1),
  blockingIssues: z.array(BlockingIssueSchema),
  stackEntries: z.array(BlueprintStackEntrySchema).max(200).optional()
});
export type ResearchContract = z.infer<typeof ResearchContractSchema>;

export const InterrogateRoundSchema = z.strictObject({
  round: z.number().int().positive(),
  questions: z.array(z.string().trim().min(1)).min(1),
  answers: z.array(z.string().trim().min(1)).min(1)
});
export type InterrogateRound = z.infer<typeof InterrogateRoundSchema>;

export const InterrogateContractSchema = z.strictObject({
  rounds: z.array(InterrogateRoundSchema).min(1),
  lockedRequirements: z.array(z.string().trim().min(1)).min(1),
  userConfirmed: z.literal(true)
});
export type InterrogateContract = z.infer<typeof InterrogateContractSchema>;

export const UNIVERSAL_CATEGORIES = [
  "standalone_apps",
  "game_engines_mods_ugc",
  "creative_dcc_plugins",
  "browser_ide_extensions",
  "bots_automation",
  "ai_agents_ml",
  "cloud_infra_libraries",
  "hardware_embedded_iot"
] as const;

export const UniversalCategorySchema = z.enum(UNIVERSAL_CATEGORIES);
export type UniversalCategory = z.infer<typeof UniversalCategorySchema>;

export const EARS_PATTERNS = [
  "ubiquitous",
  "event_driven",
  "state_driven",
  "optional",
  "unwanted",
  "complex"
] as const;

export const EarsPatternSchema = z.enum(EARS_PATTERNS);
export type EarsPattern = z.infer<typeof EarsPatternSchema>;

export const OPENSPEC_DELTA_TYPES = ["ADDED", "MODIFIED", "REMOVED"] as const;
export const OpenSpecDeltaSchema = z.enum(OPENSPEC_DELTA_TYPES);
export type OpenSpecDelta = z.infer<typeof OpenSpecDeltaSchema>;

export const EarsPrioritySchema = z.enum(["must", "should", "may"]);
export type EarsPriority = z.infer<typeof EarsPrioritySchema>;

export const EARS_REQUIREMENT_ID_REGEX = /^REQ-\d{3}$/;
export const EarsRequirementIdSchema = z
  .string()
  .regex(EARS_REQUIREMENT_ID_REGEX, "Requirement ID must match REQ-001..REQ-999.");
export type EarsRequirementId = z.infer<typeof EarsRequirementIdSchema>;

export const MAX_BLUEPRINT_REQUIREMENTS = 50;
export const MAX_BLUEPRINT_OUT_OF_SCOPE = 25;
export const MAX_BLUEPRINT_PRINCIPLES = 20;
export const MAX_BLUEPRINT_ARCHITECTURE_DECISIONS = 20;
export const MAX_SCENARIOS_PER_REQUIREMENT = 5;

export const EarsScenarioSchema = z.strictObject({
  name: z.string().trim().min(1).max(120),
  given: z.string().trim().min(1).max(240),
  when: z.string().trim().min(1).max(240),
  then: z.string().trim().min(1).max(240)
});
export type EarsScenario = z.infer<typeof EarsScenarioSchema>;

export const EarsRequirementSchema = z.strictObject({
  id: EarsRequirementIdSchema,
  title: z.string().trim().min(1).max(120),
  pattern: EarsPatternSchema,
  delta: OpenSpecDeltaSchema,
  statement: z.string().trim().min(10).max(600),
  verificationOracle: z.string().trim().min(5).max(300),
  scenarios: z.array(EarsScenarioSchema).max(MAX_SCENARIOS_PER_REQUIREMENT),
  priority: EarsPrioritySchema,
  category: z.string().trim().min(1).max(64).optional(),
  previousBehavior: z.string().trim().min(1).max(400).optional(),
  removalReason: z.string().trim().min(1).max(400).optional(),
  migrationPath: z.string().trim().min(1).max(400).optional()
});
export type EarsRequirement = z.infer<typeof EarsRequirementSchema>;

export const BlueprintDecisionSchema = z.strictObject({
  id: z.string().trim().min(1).max(32),
  title: z.string().trim().min(1).max(120),
  decision: z.string().trim().min(1).max(400),
  rationale: z.string().trim().min(1).max(400)
});
export type BlueprintDecision = z.infer<typeof BlueprintDecisionSchema>;

export const BlueprintDeltaCountsSchema = z.strictObject({
  added: z.number().int().nonnegative(),
  modified: z.number().int().nonnegative(),
  removed: z.number().int().nonnegative()
});
export type BlueprintDeltaCounts = z.infer<typeof BlueprintDeltaCountsSchema>;

export const BlueprintModeSchema = z.enum(["greenfield", "brownfield"]);
export type BlueprintMode = z.infer<typeof BlueprintModeSchema>;

export const LegacyBlueprintContractSchema = z.strictObject({
  architectureSummary: z.string().trim().min(1),
  artifacts: z.strictObject({
    requirementsPath: z.string().trim().min(1),
    designPath: z.string().trim().min(1),
    tasksPath: z.string().trim().min(1)
  }),
  userSignedOff: z.literal(true)
});
export type LegacyBlueprintContract = z.infer<typeof LegacyBlueprintContractSchema>;

export const BlueprintContractSchema = z.strictObject({
  schemaVersion: z.literal(1),
  specEngineVersion: z.string().trim().min(1).max(32),
  projectHandle: ProjectHandleSchema,
  track: ProjectTrackSchema,
  mode: BlueprintModeSchema,
  domain: DecodeDomainSchema,
  categories: z.array(UniversalCategorySchema).min(1).max(8),
  manifestHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "manifestHash must be a 64-character lowercase hex SHA-256."),
  blueprintHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "blueprintHash must be a 64-character lowercase hex SHA-256."),
  workspaceHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "workspaceHash must be a 64-character lowercase hex SHA-256.")
    .optional(),
  compiledAt: z.iso.datetime(),
  stackLock: z.array(BlueprintStackEntrySchema).max(200),
  outOfScope: z.array(z.string().trim().min(1).max(240)).max(MAX_BLUEPRINT_OUT_OF_SCOPE),
  constitutionPrinciples: z
    .array(z.string().trim().min(1).max(400))
    .min(1)
    .max(MAX_BLUEPRINT_PRINCIPLES),
  requirements: z
    .array(EarsRequirementSchema)
    .min(1)
    .max(MAX_BLUEPRINT_REQUIREMENTS),
  deltaCounts: BlueprintDeltaCountsSchema,
  architectureDecisions: z
    .array(BlueprintDecisionSchema)
    .max(MAX_BLUEPRINT_ARCHITECTURE_DECISIONS),
  resolvedAssumptions: z.array(z.string().trim().min(1).max(400)).max(50),
  specMarkdown: z.string().min(1),
  constitutionMarkdown: z.string().min(1)
});
export type BlueprintContract = z.infer<typeof BlueprintContractSchema>;

export const MAX_DAG_TASKS = 80;
export const MAX_TASK_FILES = 12;
export const MAX_TASK_DEPS = 15;
export const MAX_VERIFICATION_GATES = 5;

export const TASK_ID_REGEX = /^TASK-\d{3}$/;
export const TaskIdSchema = z
  .string()
  .regex(TASK_ID_REGEX, "Task ID must match TASK-001..TASK-999.");
export type TaskId = z.infer<typeof TaskIdSchema>;

export const TASK_STAGES = [
  "setup",
  "foundational",
  "implementation",
  "verification"
] as const;
export const TaskStageSchema = z.enum(TASK_STAGES);
export type TaskStage = z.infer<typeof TaskStageSchema>;

export const MicroTaskSchema = z.strictObject({
  id: TaskIdSchema,
  title: z.string().trim().min(1).max(120),
  description: z.string().trim().min(1).max(400),
  stage: TaskStageSchema,
  requirementIds: z
    .array(EarsRequirementIdSchema)
    .min(1)
    .max(MAX_BLUEPRINT_REQUIREMENTS),
  dependsOn: z.array(TaskIdSchema).max(MAX_TASK_DEPS),
  fileWhitelist: z.array(z.string().trim().min(1).max(240)).min(1).max(MAX_TASK_FILES),
  verificationGates: z
    .array(z.string().trim().min(1).max(200))
    .min(1)
    .max(MAX_VERIFICATION_GATES),
  estimatedMinutes: z.number().int().min(5).max(30),
  wave: z.number().int().nonnegative(),
  parallelSafe: z.boolean(),
  exclusive: z.boolean().optional()
});
export type MicroTask = z.infer<typeof MicroTaskSchema>;

export const TaskWaveSchema = z.strictObject({
  wave: z.number().int().nonnegative(),
  taskIds: z.array(TaskIdSchema).min(1),
  parallelSafe: z.boolean()
});
export type TaskWave = z.infer<typeof TaskWaveSchema>;

export const TraceabilityRowSchema = z.strictObject({
  requirementId: EarsRequirementIdSchema,
  delta: OpenSpecDeltaSchema,
  taskIds: z.array(TaskIdSchema).min(1),
  verificationOracle: z.string().trim().min(1).max(300)
});
export type TraceabilityRow = z.infer<typeof TraceabilityRowSchema>;

export const TaskGraphContractSchema = z.strictObject({
  schemaVersion: z.literal(1),
  projectHandle: ProjectHandleSchema,
  track: ProjectTrackSchema,
  mode: BlueprintModeSchema,
  manifestHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "manifestHash must be a 64-character lowercase hex SHA-256."),
  blueprintHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "blueprintHash must be a 64-character lowercase hex SHA-256."),
  tasksHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "tasksHash must be a 64-character lowercase hex SHA-256."),
  compiledAt: z.iso.datetime(),
  categories: z.array(UniversalCategorySchema).min(1).max(8),
  waves: z.array(TaskWaveSchema).min(1),
  topologicalOrder: z.array(TaskIdSchema).min(1).max(MAX_DAG_TASKS),
  tasks: z.array(MicroTaskSchema).min(1).max(MAX_DAG_TASKS),
  traceabilityMatrix: z.array(TraceabilityRowSchema).min(1),
  tasksJson: z.string().min(1),
  tasksMarkdown: z.string().min(1)
});
export type TaskGraphContract = z.infer<typeof TaskGraphContractSchema>;

export const BuildContractSchema = z.strictObject({
  completedTaskIds: z.array(z.string().trim().min(1)),
  auditPassed: z.boolean()
});
export type BuildContract = z.infer<typeof BuildContractSchema>;

export const PhaseHistoryEntrySchema = z.strictObject({
  from: PhaseSchema.nullable(),
  to: PhaseSchema,
  timestamp: z.iso.datetime()
});
export type PhaseHistoryEntry = z.infer<typeof PhaseHistoryEntrySchema>;

export const MAX_RUNTIME_PROBE_ROUTES = 6;

export const ALLOWLISTED_CHECK_TASKS = [
  "typecheck",
  "lint",
  "build",
  "test",
  "test:unit",
  "test:e2e"
] as const;
export const ALLOWLISTED_SERVER_SCRIPTS = ["preview", "start", "dev"] as const;
export const ALLOWLISTED_TASKS = [
  ...ALLOWLISTED_CHECK_TASKS,
  ...ALLOWLISTED_SERVER_SCRIPTS
] as const;

export type AllowlistedCheckTask = (typeof ALLOWLISTED_CHECK_TASKS)[number];
export type StartScriptName = (typeof ALLOWLISTED_SERVER_SCRIPTS)[number];
export type AllowlistedTaskName = (typeof ALLOWLISTED_TASKS)[number];

export const RuntimeModeSchema = z.enum(["auto", "web-ui", "api", "cli", "compile-only"]);
export type RuntimeMode = z.infer<typeof RuntimeModeSchema>;

export const ResolvedRuntimeModeSchema = z.enum(["web-ui", "api", "cli", "compile-only"]);
export type ResolvedRuntimeMode = z.infer<typeof ResolvedRuntimeModeSchema>;

export const RuntimeEcosystemSchema = z.enum([
  "node",
  "python",
  "rust",
  "go",
  "java",
  "dotnet",
  "unknown"
]);
export type EcosystemKind = z.infer<typeof RuntimeEcosystemSchema>;

export const RuntimeVerdictSchema = z.enum(["PASS", "WARN", "FAIL"]);
export type RuntimeVerdict = z.infer<typeof RuntimeVerdictSchema>;

export const RuntimeBrowserStatusSchema = z.enum(["found", "not_found", "skipped"]);
export type BrowserStatus = z.infer<typeof RuntimeBrowserStatusSchema>;

export const RuntimeBrowserSourceSchema = z.enum([
  "env_override",
  "os_standard",
  "playwright_cache",
  "puppeteer_cache",
  "custom"
]);

export const RuntimeBrowserNameSchema = z.enum([
  "chrome",
  "edge",
  "chromium",
  "brave",
  "unknown"
]);

export const LastRuntimeVerificationSummarySchema = z.strictObject({
  verdict: RuntimeVerdictSchema,
  mode: ResolvedRuntimeModeSchema,
  checkedAt: z.iso.datetime(),
  runtimeCheckHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "runtimeCheckHash must be a 64-character lowercase hex SHA-256."),
  blueprintHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "blueprintHash must be a 64-character lowercase hex SHA-256.")
    .optional(),
  readyToDeclareDone: z.boolean(),
  serverUrlUsed: z.string().trim().min(1).nullable(),
  browserStatus: RuntimeBrowserStatusSchema,
  blockingFailureCount: z.number().int().nonnegative()
});
export type LastRuntimeVerificationSummary = z.infer<typeof LastRuntimeVerificationSummarySchema>;

export const ProjectStateSchema = z.strictObject({
  schemaVersion: z.literal(1),
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
  decode: DecodeContractSchema,
  research: ResearchContractSchema.optional(),
  interrogate: InterrogateContractSchema.optional(),
  blueprint: z.union([BlueprintContractSchema, LegacyBlueprintContractSchema]).optional(),
  taskGraph: TaskGraphContractSchema.optional(),
  build: BuildContractSchema.optional(),
  lastRuntimeVerification: LastRuntimeVerificationSummarySchema.optional(),
  history: z.array(PhaseHistoryEntrySchema)
});
export type ProjectState = z.infer<typeof ProjectStateSchema>;

export function isBlueprintContractV1(
  bp: ProjectState["blueprint"]
): bp is BlueprintContract {
  return bp !== undefined && "schemaVersion" in bp && bp.schemaVersion === 1;
}

export function isTaskGraphContractV1(
  tg: ProjectState["taskGraph"] | BuildContract
): tg is TaskGraphContract {
  return tg !== undefined && "schemaVersion" in tg && tg.schemaVersion === 1;
}

export const MAX_DRIFT_FINDINGS = 200;

export const DriftSeveritySchema = z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
export type DriftSeverity = z.infer<typeof DriftSeveritySchema>;

export const DriftVerdictSchema = z.enum(["PASS", "WARN", "FAIL"]);
export type DriftVerdict = z.infer<typeof DriftVerdictSchema>;

export const DriftDetectionModeSchema = z.enum([
  "git_diff",
  "explicit_files",
  "workspace_only"
]);
export type DriftDetectionMode = z.infer<typeof DriftDetectionModeSchema>;

export const DriftFindingCodeSchema = z.enum([
  "SENSITIVE_CONFIG_DRIFT",
  "OUT_OF_WHITELIST_FILE",
  "SYMLINK_ESCAPE_DETECTED",
  "MISSING_EXPECTED_FILE",
  "UNVERIFIED_DEPENDENCY_ADDED",
  "LOCKED_VERSION_MISMATCH",
  "SHORTCUT_MARKER_DETECTED",
  "CREDENTIAL_LEAK_RISK",
  "CHANGED_FILES_TRUNCATED",
  "GIT_UNAVAILABLE"
]);
export type DriftFindingCode = z.infer<typeof DriftFindingCodeSchema>;

export const DriftFindingSchema = z.strictObject({
  id: z.string().trim().min(1).max(32),
  severity: DriftSeveritySchema,
  code: DriftFindingCodeSchema,
  path: z.string().trim().min(1).max(240).optional(),
  detail: z.string().trim().min(1).max(500),
  remediation: z.string().trim().min(1).max(400)
});
export type DriftFinding = z.infer<typeof DriftFindingSchema>;

export const DriftSummarySchema = z.strictObject({
  filesChecked: z.number().int().nonnegative(),
  outOfWhitelistCount: z.number().int().nonnegative(),
  missingExpectedCount: z.number().int().nonnegative(),
  sensitiveConfigCount: z.number().int().nonnegative(),
  stackDriftCount: z.number().int().nonnegative(),
  hygieneIssueCount: z.number().int().nonnegative(),
  criticalCount: z.number().int().nonnegative(),
  highCount: z.number().int().nonnegative(),
  mediumCount: z.number().int().nonnegative(),
  lowCount: z.number().int().nonnegative(),
  infoCount: z.number().int().nonnegative()
});
export type DriftSummary = z.infer<typeof DriftSummarySchema>;

export const DriftReportContractSchema = z.strictObject({
  schemaVersion: z.literal(1),
  projectHandle: ProjectHandleSchema,
  taskId: TaskIdSchema.optional(),
  verdict: DriftVerdictSchema,
  detectionMode: DriftDetectionModeSchema,
  manifestHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "manifestHash must be a 64-character lowercase hex SHA-256."),
  blueprintHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "blueprintHash must be a 64-character lowercase hex SHA-256."),
  tasksHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "tasksHash must be a 64-character lowercase hex SHA-256."),
  workspaceHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "workspaceHash must be a 64-character lowercase hex SHA-256."),
  reportHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "reportHash must be a 64-character lowercase hex SHA-256."),
  verifiedAt: z.iso.datetime(),
  summary: DriftSummarySchema,
  findings: z.array(DriftFindingSchema).max(MAX_DRIFT_FINDINGS),
  reportMarkdown: z.string().min(1)
});
export type DriftReportContract = z.infer<typeof DriftReportContractSchema>;

export function isDriftReportContractV1(r: unknown): r is DriftReportContract {
  return DriftReportContractSchema.safeParse(r).success;
}

export const TaskRunRecordSchema = z.strictObject({
  task: z.enum([...ALLOWLISTED_TASKS, "cli_smoke"]),
  status: z.enum(["PASS", "FAIL"]),
  exitCode: z.number().int().nullable(),
  timedOut: z.boolean(),
  durationMs: z.number().nonnegative(),
  logTail: z.string()
});
export type TaskRunRecord = z.infer<typeof TaskRunRecordSchema>;

export const RouteTelemetrySchema = z.strictObject({
  route: z.string().min(1),
  url: z.string().min(1),
  finalUrl: z.string(),
  httpStatus: z.number().int().nullable(),
  externalRedirectUrl: z.string().nullable(),
  cdpStatus: z.enum(["PASS", "WARN", "FAIL", "SKIPPED"]),
  hydrated: z.boolean().nullable(),
  blankDom: z.boolean().nullable(),
  horizontalOverflow: z.boolean().nullable(),
  frameworkErrorOverlay: z.string().nullable(),
  consoleErrors: z.array(z.string()),
  runtimeExceptions: z.array(z.string()),
  failedAssetsCount: z.number().int().nonnegative(),
  serverErrorsCount: z.number().int().nonnegative(),
  clickedControlsCount: z.number().int().nonnegative(),
  durationMs: z.number().nonnegative()
});
export type RouteTelemetry = z.infer<typeof RouteTelemetrySchema>;

export const ManualChecklistItemSchema = z.strictObject({
  id: z.string().min(1),
  title: z.string().min(1),
  step: z.string().min(1)
});
export type ManualChecklistItem = z.infer<typeof ManualChecklistItemSchema>;

export const VerifyRuntimeExecutionInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema.optional(),
  workspacePath: z.string().trim().min(1).max(1024),
  mode: RuntimeModeSchema.default("auto"),
  routes: z
    .array(z.string().trim().min(1).max(240))
    .min(1)
    .max(MAX_RUNTIME_PROBE_ROUTES)
    .default(["/"]),
  healthPath: z.string().trim().min(1).max(240).default("/"),
  serverUrl: z.string().trim().min(1).optional(),
  startScript: z.enum(ALLOWLISTED_SERVER_SCRIPTS).optional(),
  interactiveSmoke: z.boolean().default(true),
  skipBuild: z.boolean().default(false),
  skipTests: z.boolean().default(false),
  strict: z.boolean().default(false)
});
export type VerifyRuntimeExecutionInput = z.infer<typeof VerifyRuntimeExecutionInputSchema>;

export const VerifyRuntimeExecutionReportSchema = z.strictObject({
  projectHandle: ProjectHandleSchema.nullable(),
  ecosystem: RuntimeEcosystemSchema,
  requestedMode: RuntimeModeSchema,
  resolvedMode: ResolvedRuntimeModeSchema,
  verdict: RuntimeVerdictSchema,
  readyToDeclareDone: z.boolean(),
  browserStatus: RuntimeBrowserStatusSchema,
  browserUsed: z
    .strictObject({
      executablePath: z.string().min(1),
      source: RuntimeBrowserSourceSchema,
      browserName: RuntimeBrowserNameSchema
    })
    .nullable(),
  serverUrlUsed: z.string().trim().min(1).nullable(),
  tasks: z.array(TaskRunRecordSchema),
  routes: z.array(RouteTelemetrySchema),
  manualChecklist: z.array(ManualChecklistItemSchema),
  blockingFailures: z.array(z.string()),
  warnings: z.array(z.string()),
  fixDirectives: z.array(z.string()),
  runtimeCheckHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "runtimeCheckHash must be a 64-character lowercase hex SHA-256.")
});
export type VerifyRuntimeExecutionReport = z.infer<typeof VerifyRuntimeExecutionReportSchema>;
