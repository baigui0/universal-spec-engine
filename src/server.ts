import {
  McpServer,
  ResourceNotFoundError,
  ResourceTemplate,
  SdkError,
  SdkErrorCode,
  type CallToolResult,
  type ClientCapabilities,
  type ServerContext
} from "@modelcontextprotocol/server";
import {
  InMemoryTaskStore,
  TasksExtension,
  declaresTasksExtension,
  type CreateTaskParams,
  type DetailedTask,
  type InputRequests,
  type InputResponses,
  type Task,
  type TaskAccess,
  type TaskHandle,
  type TaskStore
} from "@modelcontextprotocol/server/ext/tasks";
import { z } from "zod";
import { ContractSpecError, normalizeCustomDocsHosts } from "./adapters/contract-spec.js";
import {
  HardenedHttpClient,
  HttpClientError
} from "./adapters/http-client.js";
import { AdapterRegistry, createDefaultAdapterRegistry } from "./adapters/registry.js";
import {
  ArchitectureDecisionInputSchema,
  BlueprintError,
  BlueprintWorkspaceSummarySchema,
  EarsRequirementInputSchema,
  compileBlueprint
} from "./core/blueprint.js";
import {
  BlueprintContractSchema,
  BlueprintDeltaCountsSchema,
  BlueprintModeSchema,
  DecodeContractSchema,
  DriftDetectionModeSchema,
  DriftFindingSchema,
  DriftReportContractSchema,
  DriftSummarySchema,
  DriftVerdictSchema,
  ENGINE_NAME,
  ENGINE_VERSION,
  LastRuntimeVerificationSummarySchema,
  MAX_BLUEPRINT_ARCHITECTURE_DECISIONS,
  MAX_BLUEPRINT_OUT_OF_SCOPE,
  MAX_BLUEPRINT_PRINCIPLES,
  MAX_BLUEPRINT_REQUIREMENTS,
  MAX_DAG_TASKS,
  MAX_DRIFT_FINDINGS,
  LockedQuickTasteSchema,
  MotionChoreographyEntrySchema,
  PhaseSchema,
  ProjectHandleSchema,
  ProjectStateSchema,
  QuickTasteDiscoverySchema,
  QuickTastePreferencesSchema,
  ResolvedRuntimeModeSchema,
  RuntimeVerdictSchema,
  SHA256_HEX_REGEX,
  StackCandidateSchema,
  TaskGraphContractSchema,
  VerifyRuntimeExecutionInputSchema,
  VerifyRuntimeExecutionReportSchema,
  VisualAssetPlanEntrySchema,
  isBlueprintContractV1,
  type LastRuntimeVerificationSummary
} from "./core/contracts.js";
import type { ProEnvLike } from "./bridge/entitlement.js";
import { registerUnifiedMcpBridge } from "./bridge/unified-mcp-bridge.js";
import {
  buildQuickTasteDiscoveryPrompt,
  resolveQuickTastePreferences
} from "./core/quick-taste.js";
import { CdpProbeError } from "./core/cdp-ui-probe.js";
import {
  DriftVerifierError,
  MAX_CHANGED_FILES,
  verifyBuildConformance
} from "./core/drift-verifier.js";
import {
  RuntimeVerifierError,
  verifyRuntimeExecution,
  type RuntimeProgressEvent,
  type RuntimeVerifierDeps
} from "./core/runtime-verifier.js";
import {
  InterrogationAnswerMapSchema,
  InterrogationError,
  InterrogationRoundSchema,
  buildBestDefaultAnswersForRound,
  buildElicitationFormSchema,
  generateInterrogationRound,
  validateAndMergeInterrogationAnswers
} from "./core/interrogation.js";
import { isWebUiProject } from "./core/web-craft.js";
import {
  VerifiedStackManifestSchema,
  buildVerifiedStackManifest,
  toResearchContract,
  type VerifiedStackManifest
} from "./core/manifest.js";
import {
  RoleDetailLevelSchema,
  RoleIdSchema,
  RolePanelError,
  RolePanelResultSchema,
  getBuiltInRoleById,
  listBuiltInRoleIndex,
  selectRolePanel
} from "./core/roles.js";
import { isAbortError, sanitizeExternalText, stripFilesystemPaths } from "./core/sanitize.js";
import {
  ProjectStateMachine,
  StateMachineError,
  evaluateBlueprintGateReasons,
  evaluateBuildGateReasons,
  type GateStatus,
  type StateMachineErrorCode
} from "./core/state-machine.js";
import {
  MicroTaskInputSchema,
  TaskGraphError,
  compileTaskGraph
} from "./core/task-graph.js";
import {
  TrackRecommendationSchema,
  WorkspaceError,
  WorkspaceScanSchema,
  inspectWorkspace,
  recommendTrack
} from "./core/workspace.js";
import { resolveDefaultDataDir } from "./core/data-dir.js";

export interface SpecEngineServerBridgeDeps {
  readonly env?: ProEnvLike | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

export interface SpecEngineServerDeps {
  readonly stateMachine?: ProjectStateMachine | undefined;
  readonly httpClient?: HardenedHttpClient | undefined;
  readonly registry?: AdapterRegistry | undefined;
  readonly dataDir?: string | undefined;
  readonly maxRetainedTasks?: number | undefined;
  readonly runtimeVerifierDeps?: RuntimeVerifierDeps | undefined;
  readonly proBridge?: SpecEngineServerBridgeDeps | undefined;
}

const GateStatusSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  nextPhase: PhaseSchema.nullable(),
  canAdvance: z.boolean(),
  blockingReasons: z.array(z.string()),
  nextPhaseRequirements: z.array(z.string())
});

const InitProjectOutputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  state: ProjectStateSchema,
  gateStatus: GateStatusSchema,
  quickTasteDiscovery: QuickTasteDiscoverySchema.optional(),
  lockedTaste: LockedQuickTasteSchema.optional(),
  lockedTasteConfirmation: z.string().optional()
});

const DEFAULT_TASK_TTL_MS = 2 * 60 * 1000;
const DEFAULT_TASK_POLL_INTERVAL_MS = 500;
const MAX_ACTIVE_RESEARCH_TASKS = 4;
export const MAX_RETAINED_RESEARCH_TASKS = 32;

class TaskCapacityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "TaskCapacityError";
  }
}

class BoundedTaskStore implements TaskStore {
  private readonly inner: InMemoryTaskStore;
  private readonly maxRetainedTasks: number;
  private readonly retainedTasks = new Map<string, { terminal: boolean }>();

  public constructor(maxRetainedTasks: number, inner = new InMemoryTaskStore()) {
    this.maxRetainedTasks = Math.max(1, maxRetainedTasks);
    this.inner = inner;
  }

  private async pruneExpiredAndEvictIfNeeded(): Promise<void> {
    for (const taskId of this.retainedTasks.keys()) {
      const existing = await this.inner.get(taskId);
      if (existing === undefined) {
        this.retainedTasks.delete(taskId);
      } else if (
        existing.status === "completed" ||
        existing.status === "failed" ||
        existing.status === "cancelled"
      ) {
        const entry = this.retainedTasks.get(taskId);
        if (entry !== undefined) {
          entry.terminal = true;
        }
      }
    }

    if (this.retainedTasks.size < this.maxRetainedTasks) {
      return;
    }

    for (const [taskId, entry] of this.retainedTasks) {
      if (entry.terminal) {
        this.retainedTasks.delete(taskId);
        if (this.retainedTasks.size < this.maxRetainedTasks) {
          return;
        }
      }
    }

    if (this.retainedTasks.size >= this.maxRetainedTasks) {
      throw new TaskCapacityError(
        `Retained task store capacity reached (limit: ${this.maxRetainedTasks}).`
      );
    }
  }

  public async create(params: CreateTaskParams): Promise<Task> {
    await this.pruneExpiredAndEvictIfNeeded();
    const task = await this.inner.create(params);
    this.retainedTasks.set(task.taskId, { terminal: false });
    return task;
  }

  public async get(taskId: string, access?: TaskAccess): Promise<DetailedTask | undefined> {
    if (!this.retainedTasks.has(taskId)) {
      return undefined;
    }
    return this.inner.get(taskId, access);
  }

  public async update(
    taskId: string,
    inputResponses: InputResponses,
    access?: TaskAccess
  ): Promise<boolean> {
    if (!this.retainedTasks.has(taskId)) {
      return false;
    }
    return this.inner.update(taskId, inputResponses, access);
  }

  public async cancel(taskId: string, access?: TaskAccess): Promise<boolean> {
    if (!this.retainedTasks.has(taskId)) {
      return false;
    }
    const cancelled = await this.inner.cancel(taskId, access);
    if (cancelled) {
      const entry = this.retainedTasks.get(taskId);
      if (entry !== undefined) {
        entry.terminal = true;
      }
    }
    return cancelled;
  }

  public handle(taskId: string): TaskHandle {
    const innerHandle = this.inner.handle(taskId);
    const markTerminal = (): void => {
      const entry = this.retainedTasks.get(taskId);
      if (entry !== undefined) {
        entry.terminal = true;
      }
    };

    return {
      get taskId(): string {
        return innerHandle.taskId;
      },
      get signal(): AbortSignal {
        return innerHandle.signal;
      },
      status: (message: string) => innerHandle.status(message),
      requireInput: (requests: InputRequests) => innerHandle.requireInput(requests),
      complete: async (result: CallToolResult) => {
        await innerHandle.complete(result);
        markTerminal();
      },
      fail: async (error: { code: number; message: string; data?: unknown }) => {
        await innerHandle.fail(error);
        markTerminal();
      }
    };
  }

  public close(): void {
    this.retainedTasks.clear();
    this.inner.close();
  }
}

const RunStackResearchInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  stackCandidates: z.array(StackCandidateSchema).min(1).optional(),
  asyncMode: z.boolean().optional()
});

const RunStackResearchOutputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  manifest: VerifiedStackManifestSchema,
  gateStatus: GateStatusSchema
});

const GetProjectStateInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema
});

const GetProjectStateOutputSchema = z.strictObject({
  ...InitProjectOutputSchema.shape,
  lastRuntimeVerification: LastRuntimeVerificationSummarySchema.optional()
});

const GetRolePanelInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  detailLevel: RoleDetailLevelSchema.default("index"),
  roleIds: z.array(RoleIdSchema).min(1).max(10).optional()
});

const ResolveBlockingIssueInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  issueId: z.string().trim().min(1).max(160),
  resolutionNote: z.string().trim().min(10).max(512)
});

const ResolveBlockingIssueOutputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  resolvedIssueId: z.string().min(1),
  unresolvedCount: z.number().int().nonnegative(),
  gateStatus: GateStatusSchema
});

const RunInterrogationRoundInputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  roundNumber: z.number().int().min(1).max(3).optional(),
  answers: InterrogationAnswerMapSchema.optional(),
  usePlaceholderCopy: z.boolean().optional(),
  useBestDefaults: z.boolean().optional(),
  tastePreferences: QuickTastePreferencesSchema.optional(),
  quickTasteAutoPick: z.boolean().optional(),
  preferNativeElicitation: z.boolean().default(true)
});

const RunInterrogationRoundOutputSchema = z.strictObject({
  mode: z.enum(["submitted", "native_elicitation", "manual_tool_fallback"]),
  projectHandle: ProjectHandleSchema,
  currentPhase: PhaseSchema,
  round: InterrogationRoundSchema,
  elicitationAction: z.enum(["accept", "decline", "cancel"]).optional(),
  sanitizedAnswers: InterrogationAnswerMapSchema.optional(),
  completedRounds: z.number().int().nonnegative().optional(),
  readyForBlueprint: z.boolean().optional(),
  requestedSchema: z.record(z.string(), z.unknown()).optional(),
  quickTasteDiscovery: QuickTasteDiscoverySchema.optional(),
  lockedTaste: LockedQuickTasteSchema.optional(),
  lockedTasteConfirmation: z.string().optional(),
  gateStatus: GateStatusSchema
});

const InspectWorkspaceInputSchema = z.strictObject({
  workspaceRoot: z.string().trim().min(1).max(1024)
});

const InspectWorkspaceOutputSchema = z.strictObject({
  scan: WorkspaceScanSchema,
  recommendation: TrackRecommendationSchema
});

const CompileBlueprintInputSchema = z
  .strictObject({
    handle: ProjectHandleSchema.optional(),
    projectHandle: ProjectHandleSchema.optional(),
    mode: BlueprintModeSchema.optional(),
    workspaceSummary: BlueprintWorkspaceSummarySchema.optional(),
    requirements: z.array(EarsRequirementInputSchema).min(1).max(MAX_BLUEPRINT_REQUIREMENTS).optional(),
    outOfScope: z.array(z.string().trim().min(1).max(300)).max(MAX_BLUEPRINT_OUT_OF_SCOPE).optional(),
    architectureDecisions: z
      .array(ArchitectureDecisionInputSchema)
      .max(MAX_BLUEPRINT_ARCHITECTURE_DECISIONS)
      .optional(),
    extraPrinciples: z.array(z.string().trim().min(1).max(400)).max(MAX_BLUEPRINT_PRINCIPLES).optional(),
    motionChoreography: z.array(MotionChoreographyEntrySchema).min(1).max(20).optional(),
    visualAssetPlan: z.array(VisualAssetPlanEntrySchema).min(1).max(20).optional()
  })
  .refine((data) => data.handle !== undefined || data.projectHandle !== undefined, {
    message: "Either handle or projectHandle must be provided."
  });

const CompileBlueprintOutputSchema = z.strictObject({
  handle: ProjectHandleSchema,
  phase: z.literal("BLUEPRINT"),
  blueprintHash: z.string().regex(SHA256_HEX_REGEX),
  manifestHash: z.string().regex(SHA256_HEX_REGEX),
  requirementCount: z.number().int().positive(),
  deltaCounts: BlueprintDeltaCountsSchema,
  specMarkdown: z.string().min(1),
  constitutionMarkdown: z.string().min(1),
  blueprint: BlueprintContractSchema
});

const CompileTasksInputSchema = z
  .strictObject({
    handle: ProjectHandleSchema.optional(),
    projectHandle: ProjectHandleSchema.optional(),
    tasks: z.array(MicroTaskInputSchema).min(1).max(MAX_DAG_TASKS).optional()
  })
  .refine((data) => data.handle !== undefined || data.projectHandle !== undefined, {
    message: "Either handle or projectHandle must be provided."
  });

const CompileTasksOutputSchema = z.strictObject({
  handle: ProjectHandleSchema,
  phase: z.literal("BUILD"),
  tasksHash: z.string().regex(SHA256_HEX_REGEX),
  blueprintHash: z.string().regex(SHA256_HEX_REGEX),
  manifestHash: z.string().regex(SHA256_HEX_REGEX),
  taskCount: z.number().int().positive(),
  waveCount: z.number().int().positive(),
  tasksJson: z.string().min(1),
  tasksMarkdown: z.string().min(1),
  taskGraph: TaskGraphContractSchema
});

const VerifyBuildConformanceInputSchema = z
  .strictObject({
    handle: ProjectHandleSchema.optional(),
    projectHandle: ProjectHandleSchema.optional(),
    workspaceRoot: z.string().trim().min(1).max(1024),
    taskId: z.string().trim().min(1).max(64).optional(),
    changedFiles: z.array(z.string().min(1).max(300)).max(MAX_CHANGED_FILES).optional(),
    checkStaticHygiene: z.boolean().default(true)
  })
  .refine((data) => data.handle !== undefined || data.projectHandle !== undefined, {
    message: "Either handle or projectHandle must be provided."
  });

const VerifyBuildConformanceOutputSchema = z.strictObject({
  handle: ProjectHandleSchema,
  verdict: DriftVerdictSchema,
  detectionMode: DriftDetectionModeSchema,
  reportHash: z.string().regex(SHA256_HEX_REGEX),
  summary: DriftSummarySchema,
  findings: z.array(DriftFindingSchema).max(MAX_DRIFT_FINDINGS),
  fixDirectives: z.array(z.string()),
  reportMarkdown: z.string().min(1),
  report: DriftReportContractSchema
});

const VerifyRuntimeExecutionToolInputSchema = z
  .strictObject({
    handle: ProjectHandleSchema.optional(),
    ...VerifyRuntimeExecutionInputSchema.shape
  })
  .refine((data) => data.handle !== undefined || data.projectHandle !== undefined, {
    message: "Either handle or projectHandle must be provided."
  });

const VerifyRuntimeExecutionOutputSchema = z.strictObject({
  projectHandle: ProjectHandleSchema,
  verdict: RuntimeVerdictSchema,
  resolvedMode: ResolvedRuntimeModeSchema,
  readyToDeclareDone: z.boolean(),
  runtimeCheckHash: z.string().regex(SHA256_HEX_REGEX),
  blockingFailures: z.array(z.string()),
  warnings: z.array(z.string()),
  fixDirectives: z.array(z.string()),
  lastRuntimeVerification: LastRuntimeVerificationSummarySchema,
  report: VerifyRuntimeExecutionReportSchema
});

const RUNTIME_STAGE_PROGRESS: Readonly<Record<RuntimeProgressEvent["stage"], number>> = {
  validate: 1,
  detect: 2,
  tasks: 3,
  server_boot: 4,
  probe: 5,
  cli_smoke: 5,
  done: 6
};

function serializeGateStatus(gateStatus: GateStatus): z.infer<typeof GateStatusSchema> {
  return {
    projectHandle: gateStatus.projectHandle,
    currentPhase: gateStatus.currentPhase,
    nextPhase: gateStatus.nextPhase,
    canAdvance: gateStatus.canAdvance,
    blockingReasons: [...gateStatus.blockingReasons],
    nextPhaseRequirements: [...gateStatus.nextPhaseRequirements]
  };
}

function mapStateMachineErrorMessage(code: StateMachineErrorCode, rawMessage: string): string {
  switch (code) {
    case "SYMLINK_REJECTED":
      return "Refused to access an unsafe symbolic link in project storage.";
    case "PATH_TRAVERSAL_BLOCKED":
      return "Invalid project handle: path traversal is not permitted.";
    case "PERSISTENCE_FAILED":
      return "Failed to read or write project state in storage.";
    case "CORRUPTED_STATE":
      return "Stored project state failed integrity or schema validation.";
    case "INVALID_HANDLE":
    case "INVALID_INPUT":
    case "NOT_FOUND":
    case "PROJECT_NOT_FOUND":
    case "PHASE_SKIP_BLOCKED":
    case "INVALID_TRANSITION":
    case "CONTRACT_VALIDATION_FAILED":
    case "BLOCKING_ISSUES_UNRESOLVED":
    case "GATE_BLOCKED":
      return stripFilesystemPaths(rawMessage);
  }
}

function supportsFormElicitation(capabilities: ClientCapabilities | undefined): boolean {
  const elicitation = capabilities?.elicitation;
  if (elicitation === undefined) {
    return false;
  }
  if (elicitation.form !== undefined) {
    return true;
  }
  return elicitation.url === undefined && Object.keys(elicitation).length === 0;
}

export function formatToolError(
  err: unknown,
  signal?: AbortSignal
): CallToolResult & { isError: true } {
  let code = "INTERNAL_ERROR";
  let message = "An internal error occurred while executing the tool.";

  if (isAbortError(err, signal)) {
    code = "REQUEST_CANCELLED";
    message = "The request was cancelled.";
  } else if (err instanceof StateMachineError) {
    code = err.code;
    message = mapStateMachineErrorMessage(err.code, err.message);
  } else if (err instanceof HttpClientError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof ContractSpecError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof RolePanelError) {
    code = err.code;
    message = stripFilesystemPaths(err.message);
  } else if (err instanceof InterrogationError) {
    code = err.code;
    message = stripFilesystemPaths(err.message);
  } else if (err instanceof WorkspaceError) {
    code = err.code;
    message = stripFilesystemPaths(err.message);
  } else if (err instanceof BlueprintError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof TaskGraphError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof DriftVerifierError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof RuntimeVerifierError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof CdpProbeError) {
    code = err.code;
    message = sanitizeExternalText(stripFilesystemPaths(err.message), 512);
  } else if (err instanceof z.ZodError) {
    code = "VALIDATION_ERROR";
    const issueSummary = err.issues
      .map((issue) => `${issue.path.join(".") || "input"}: ${issue.message}`)
      .join("; ");
    message = stripFilesystemPaths(issueSummary || "Input validation failed.");
  } else {
    const rawDetail = err instanceof Error ? err.message : String(err);
    const safeDetail = stripFilesystemPaths(rawDetail);
    process.stderr.write(`[${ENGINE_NAME}] Unexpected tool error: ${safeDetail}\n`);
  }

  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({ error: { code, message } })
      }
    ]
  };
}

async function emitProgressNotification(
  ctx: Pick<ServerContext, "mcpReq">,
  progress: number,
  total: number,
  message: string
): Promise<void> {
  const progressToken = ctx.mcpReq._meta?.progressToken;
  if (progressToken === undefined) {
    return;
  }

  try {
    await ctx.mcpReq.notify({
      method: "notifications/progress",
      params: {
        progressToken,
        progress,
        total,
        message
      }
    });
  } catch (err: unknown) {
    if (isAbortError(err, ctx.mcpReq.signal) || ctx.mcpReq.signal.aborted) {
      throw err;
    }
    const detail = stripFilesystemPaths(err instanceof Error ? err.message : String(err));
    process.stderr.write(`[${ENGINE_NAME}] Progress notification failed: ${detail}\n`);
  }
}

function isDomainToolError(err: unknown): boolean {
  return (
    err instanceof StateMachineError ||
    err instanceof HttpClientError ||
    err instanceof ContractSpecError ||
    err instanceof z.ZodError ||
    err instanceof InterrogationError ||
    err instanceof RolePanelError ||
    err instanceof WorkspaceError ||
    err instanceof BlueprintError ||
    err instanceof TaskGraphError ||
    err instanceof DriftVerifierError ||
    err instanceof RuntimeVerifierError ||
    err instanceof CdpProbeError
  );
}

interface BackgroundResearchTaskParams {
  readonly taskHandle: TaskHandle;
  readonly taskAbortController: AbortController;
  readonly onTaskAbort: () => void;
  readonly activeResearchTasks: Map<string, AbortController>;
  readonly inFlightResearchHandles: Set<string>;
  readonly projectHandle: string;
  readonly candidates: readonly z.infer<typeof StackCandidateSchema>[];
  readonly registry: AdapterRegistry;
  readonly stateMachine: ProjectStateMachine;
  readonly onManifestVerified?: ((projectHandle: string, manifest: VerifiedStackManifest) => void) | undefined;
}

async function executeResearchTask(params: BackgroundResearchTaskParams): Promise<void> {
  const {
    taskHandle,
    taskAbortController,
    onTaskAbort,
    activeResearchTasks,
    inFlightResearchHandles,
    projectHandle,
    candidates,
    registry,
    stateMachine,
    onManifestVerified
  } = params;

  try {
    await taskHandle.status(
      `Starting stack research for ${candidates.length} candidate(s)...`
    );
    taskAbortController.signal.throwIfAborted();

    const manifest = await buildVerifiedStackManifest(candidates, registry, {
      signal: taskAbortController.signal,
      onProgress: async ({ completed, total, target }) => {
        await taskHandle.status(`Verified ${completed}/${total}: ${target}`);
      }
    });

    taskAbortController.signal.throwIfAborted();
    onManifestVerified?.(projectHandle, manifest);
    const researchContract = toResearchContract(manifest);
    const updatedState = await stateMachine.recordResearch(projectHandle, researchContract, {
      signal: taskAbortController.signal
    });
    const gateStatus = await stateMachine.getGateStatus(updatedState.projectHandle);

    const output = {
      projectHandle: updatedState.projectHandle,
      currentPhase: updatedState.currentPhase,
      manifest,
      gateStatus: serializeGateStatus(gateStatus)
    };

    await taskHandle.complete({
      content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
      structuredContent: output
    });
  } catch (err: unknown) {
    if (isAbortError(err, taskAbortController.signal) || taskAbortController.signal.aborted) {
      process.stderr.write(
        `[${ENGINE_NAME}] Background research task ${taskHandle.taskId} aborted.\n`
      );
    } else if (isDomainToolError(err)) {
      await taskHandle.complete(formatToolError(err, taskAbortController.signal));
    } else {
      const rawDetail = err instanceof Error ? err.message : String(err);
      const safeDetail = stripFilesystemPaths(rawDetail);
      process.stderr.write(
        `[${ENGINE_NAME}] Unexpected background research task error (${taskHandle.taskId}): ${safeDetail}\n`
      );
      await taskHandle.fail({
        code: -32603,
        message: safeDetail || "An internal error occurred while executing the research task."
      });
    }
  } finally {
    taskHandle.signal.removeEventListener("abort", onTaskAbort);
    activeResearchTasks.delete(taskHandle.taskId);
    inFlightResearchHandles.delete(projectHandle);
  }
}

export function createSpecEngineServer(deps?: SpecEngineServerDeps): McpServer {
  const dataDir = deps?.dataDir ?? resolveDefaultDataDir();
  const stateMachine = deps?.stateMachine ?? new ProjectStateMachine({ dataDir });
  const httpClient = deps?.httpClient ?? new HardenedHttpClient();
  const registry =
    deps?.registry ??
    createDefaultAdapterRegistry(httpClient, { includeContractSpec: true });
  const taskStore = new BoundedTaskStore(
    deps?.maxRetainedTasks ?? MAX_RETAINED_RESEARCH_TASKS
  );
  const tasksExtension = new TasksExtension(taskStore, {
    defaultTtlMs: DEFAULT_TASK_TTL_MS,
    defaultPollIntervalMs: DEFAULT_TASK_POLL_INTERVAL_MS
  });
  const activeResearchTasks = new Map<string, AbortController>();
  const inFlightResearchHandles = new Set<string>();
  const verifiedManifestCache = new Map<string, VerifiedStackManifest>();
  const cacheVerifiedManifest = (projectHandle: string, manifest: VerifiedStackManifest): void => {
    const key = `${projectHandle}:${manifest.manifestHash}`;
    if (verifiedManifestCache.has(key)) {
      verifiedManifestCache.delete(key);
    } else if (verifiedManifestCache.size >= 64) {
      const oldestKey = verifiedManifestCache.keys().next().value;
      if (oldestKey !== undefined) {
        verifiedManifestCache.delete(oldestKey);
      }
    }
    verifiedManifestCache.set(key, manifest);
  };

  const server = new McpServer(
    {
      name: ENGINE_NAME,
      version: ENGINE_VERSION
    },
    {
      capabilities: {
        tools: {},
        resources: {}
      },
      extensions: [tasksExtension]
    }
  );

  const originalClose = server.close.bind(server);
  server.close = async (): Promise<void> => {
    for (const controller of activeResearchTasks.values()) {
      controller.abort(new Error("Server closed"));
    }
    activeResearchTasks.clear();
    inFlightResearchHandles.clear();
    verifiedManifestCache.clear();
    taskStore.close();
    await originalClose();
  };

  server.registerTool(
    "init_project",
    {
      title: "Initialize Project",
      description:
        "Create a new project in the DECODE phase from a validated DecodeContract and return its handle, state, and gate status.",
      inputSchema: DecodeContractSchema,
      outputSchema: InitProjectOutputSchema
    },
    async (args) => {
      try {
        const normalizedDecode =
          args.customDocsHosts !== undefined
            ? {
                ...args,
                customDocsHosts: normalizeCustomDocsHosts(args.customDocsHosts)
              }
            : args;
        const state = await stateMachine.createProject(normalizedDecode);
        const gateStatus = await stateMachine.getGateStatus(state.projectHandle);
        const lockedTaste =
          normalizedDecode.tastePreferences !== undefined
            ? resolveQuickTastePreferences(normalizedDecode.tastePreferences, normalizedDecode)
            : undefined;
        const quickTasteDiscovery =
          lockedTaste === undefined ? buildQuickTasteDiscoveryPrompt(normalizedDecode) : undefined;
        const output = {
          projectHandle: state.projectHandle,
          currentPhase: state.currentPhase,
          state,
          gateStatus: serializeGateStatus(gateStatus),
          ...(quickTasteDiscovery !== undefined ? { quickTasteDiscovery } : {}),
          ...(lockedTaste !== undefined
            ? {
                lockedTaste,
                lockedTasteConfirmation: lockedTaste.confirmationSummary
              }
            : {}),
          ...(state.lastRuntimeVerification !== undefined
            ? { lastRuntimeVerification: state.lastRuntimeVerification }
            : {})
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "run_stack_research",
    {
      title: "Run Stack Research",
      description:
        "Verify stack candidates against Tier-1 research adapters, persist a VerifiedStackManifest as a ResearchContract, and transition DECODE -> RESEARCH.",
      inputSchema: RunStackResearchInputSchema,
      outputSchema: RunStackResearchOutputSchema
    },
    async (args, ctx) => {
      if (inFlightResearchHandles.has(args.projectHandle)) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: {
                  code: "CONCURRENT_RESEARCH_IN_PROGRESS",
                  message: `Stack research is already in progress for project ${args.projectHandle}.`
                }
              })
            }
          ]
        };
      }

      inFlightResearchHandles.add(args.projectHandle);
      let handedOffToAsyncTask = false;

      try {
        const project = await stateMachine.getProject(args.projectHandle);
        if (project.currentPhase !== "DECODE" && project.currentPhase !== "RESEARCH") {
          throw new StateMachineError(
            "INVALID_TRANSITION",
            `Cannot run stack research while project is in phase ${project.currentPhase}.`
          );
        }

        const candidates = args.stackCandidates ?? project.decode.stackCandidates;
        if (candidates.length === 0) {
          throw new StateMachineError(
            "CONTRACT_VALIDATION_FAILED",
            "No stack candidates provided and project decode.stackCandidates is empty."
          );
        }

        const rawCustomHosts = project.decode.customDocsHosts;
        const normalizedCustomHosts =
          rawCustomHosts !== undefined && rawCustomHosts.length > 0
            ? normalizeCustomDocsHosts(rawCustomHosts)
            : undefined;
        let effectiveRegistry = registry;
        if (deps?.registry === undefined && normalizedCustomHosts !== undefined) {
          const effectiveClient = httpClient.withExtraAllowedHosts(normalizedCustomHosts);
          effectiveRegistry = createDefaultAdapterRegistry(effectiveClient, {
            extraAllowedHosts: normalizedCustomHosts
          });
        }

        ctx.mcpReq.signal.throwIfAborted();

        if (args.asyncMode === true && declaresTasksExtension(ctx)) {
          if (activeResearchTasks.size >= MAX_ACTIVE_RESEARCH_TASKS) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    error: {
                      code: "TOO_MANY_TASKS",
                      message: `Too many active background research tasks (limit: ${MAX_ACTIVE_RESEARCH_TASKS}).`
                    }
                  })
                }
              ]
            };
          }

          let taskResult;
          try {
            taskResult = await tasksExtension.create(ctx, {
              context: { tool: "run_stack_research", projectHandle: args.projectHandle }
            });
          } catch (createErr: unknown) {
            if (createErr instanceof TaskCapacityError) {
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      error: {
                        code: "TOO_MANY_TASKS",
                        message: createErr.message
                      }
                    })
                  }
                ]
              };
            }
            throw createErr;
          }

          const taskHandle = taskStore.handle(taskResult.taskId);
          const taskAbortController = new AbortController();
          activeResearchTasks.set(taskResult.taskId, taskAbortController);

          const onTaskAbort = (): void => {
            taskAbortController.abort(taskHandle.signal.reason);
          };
          if (taskHandle.signal.aborted) {
            onTaskAbort();
          } else {
            taskHandle.signal.addEventListener("abort", onTaskAbort, { once: true });
          }

          handedOffToAsyncTask = true;
          void executeResearchTask({
            taskHandle,
            taskAbortController,
            onTaskAbort,
            activeResearchTasks,
            inFlightResearchHandles,
            projectHandle: args.projectHandle,
            candidates,
            registry: effectiveRegistry,
            stateMachine,
            onManifestVerified: cacheVerifiedManifest
          });

          return taskResult;
        }

        const manifest = await buildVerifiedStackManifest(candidates, effectiveRegistry, {
          signal: ctx.mcpReq.signal,
          onProgress: async ({ completed, total, target }) => {
            await emitProgressNotification(
              ctx,
              completed,
              total,
              `Verified ${completed}/${total}: ${target}`
            );
          }
        });
        ctx.mcpReq.signal.throwIfAborted();
        cacheVerifiedManifest(args.projectHandle, manifest);
        const researchContract = toResearchContract(manifest);
        const updatedState = await stateMachine.recordResearch(
          args.projectHandle,
          researchContract,
          { signal: ctx.mcpReq.signal }
        );
        const gateStatus = await stateMachine.getGateStatus(updatedState.projectHandle);

        const output = {
          projectHandle: updatedState.projectHandle,
          currentPhase: updatedState.currentPhase,
          manifest,
          gateStatus: serializeGateStatus(gateStatus)
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err, ctx.mcpReq.signal);
      } finally {
        if (!handedOffToAsyncTask) {
          inFlightResearchHandles.delete(args.projectHandle);
        }
      }
    }
  );

  server.registerTool(
    "get_project_state",
    {
      title: "Get Project State",
      description:
        "Load a persisted project by handle and return its current phase, full state, and phase gate status.",
      inputSchema: GetProjectStateInputSchema,
      outputSchema: GetProjectStateOutputSchema
    },
    async (args) => {
      try {
        const state = await stateMachine.getProject(args.projectHandle);
        const gateStatus = await stateMachine.getGateStatus(state.projectHandle);
        const output = {
          projectHandle: state.projectHandle,
          currentPhase: state.currentPhase,
          state,
          gateStatus: serializeGateStatus(gateStatus),
          ...(state.lastRuntimeVerification !== undefined
            ? { lastRuntimeVerification: state.lastRuntimeVerification }
            : {})
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "get_role_panel",
    {
      title: "Get Dynamic Industry Role Panel",
      description:
        "Select a deterministic, domain- and stack-adaptive panel of senior engineering roles with progressive disclosure (index vs full).",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: GetRolePanelInputSchema,
      outputSchema: RolePanelResultSchema
    },
    async (args) => {
      try {
        const project = await stateMachine.getProject(args.projectHandle);
        const payload = selectRolePanel(project, {
          detailLevel: args.detailLevel,
          roleIds: args.roleIds
        });
        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "resolve_blocking_issue",
    {
      title: "Resolve Research Blocking Issue",
      description:
        "Explicitly resolve a single research blocking issue with an auditable resolution note (>= 10 non-whitespace characters) while leaving other blockers untouched.",
      annotations: {
        readOnlyHint: false,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: ResolveBlockingIssueInputSchema,
      outputSchema: ResolveBlockingIssueOutputSchema
    },
    async (args) => {
      try {
        const updatedState = await stateMachine.resolveBlockingIssue(args.projectHandle, {
          issueId: args.issueId,
          resolutionNote: args.resolutionNote
        });
        const gateStatus = await stateMachine.getGateStatus(updatedState.projectHandle);
        const unresolvedCount =
          updatedState.research?.blockingIssues.filter((issue) => !issue.resolved).length ?? 0;

        const output = {
          projectHandle: updatedState.projectHandle,
          currentPhase: updatedState.currentPhase,
          resolvedIssueId: sanitizeExternalText(args.issueId, 160),
          unresolvedCount,
          gateStatus: serializeGateStatus(gateStatus)
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "run_interrogation_round",
    {
      title: "Run Layered Interrogation Round",
      description:
        "Generate and execute a domain- and stack-adaptive interrogation round (1-3) using MCP native Form Elicitation when supported or a structured manual fallback.",
      annotations: {
        readOnlyHint: false,
        idempotentHint: false,
        openWorldHint: false
      },
      inputSchema: RunInterrogationRoundInputSchema,
      outputSchema: RunInterrogationRoundOutputSchema
    },
    async (args, ctx) => {
      try {
        ctx.mcpReq.signal.throwIfAborted();
        const project = await stateMachine.getProject(args.projectHandle);

        if (project.currentPhase !== "RESEARCH" && project.currentPhase !== "INTERROGATE") {
          throw new StateMachineError(
            "INVALID_TRANSITION",
            `Cannot run interrogation while project is in phase ${project.currentPhase}.`
          );
        }

        if (project.research === undefined) {
          throw new StateMachineError(
            "GATE_BLOCKED",
            "Cannot run interrogation without recorded research."
          );
        }

        const unresolved = project.research.blockingIssues.filter((issue) => !issue.resolved);
        if (unresolved.length > 0) {
          const unresolvedIds = unresolved.map((issue) => issue.id).join(", ");
          throw new StateMachineError(
            "GATE_BLOCKED",
            `Cannot run interrogation with unresolved blocking issues: ${unresolvedIds}`
          );
        }

        const panel = selectRolePanel(project, { detailLevel: "full" });
        const round = generateInterrogationRound(project, panel, args.roundNumber);
        const isWebUi = isWebUiProject(project);
        const explicitTastePrefs =
          args.tastePreferences ??
          (args.quickTasteAutoPick === true ? { autoPickBest: true } : undefined);
        const effectiveTastePrefs = explicitTastePrefs ?? project.decode.tastePreferences;
        const resolvedTaste =
          effectiveTastePrefs !== undefined
            ? resolveQuickTastePreferences(effectiveTastePrefs, project.decode)
            : project.interrogate?.lockedTaste;

        if (
          args.answers !== undefined ||
          args.useBestDefaults === true ||
          explicitTastePrefs !== undefined
        ) {
          const autoFillDefaults =
            args.useBestDefaults === true ||
            (args.answers === undefined && explicitTastePrefs !== undefined);
          const baseDefaults = autoFillDefaults
            ? buildBestDefaultAnswersForRound(project, round, {
                usePlaceholderCopy: args.usePlaceholderCopy
              })
            : {};
          if (
            autoFillDefaults &&
            resolvedTaste !== undefined &&
            round.questions.some((q) => q.id === "visual-archetype") &&
            args.answers?.["visual-archetype"] === undefined
          ) {
            baseDefaults["visual-archetype"] = resolvedTaste.suggestedVisualArchetype;
          }
          const mergedRawAnswers: Record<string, unknown> = {
            ...baseDefaults,
            ...(args.answers ?? {})
          };
          if (
            args.usePlaceholderCopy !== undefined &&
            round.questions.some((q) => q.id === "use-placeholder-copy") &&
            mergedRawAnswers["use-placeholder-copy"] === undefined
          ) {
            mergedRawAnswers["use-placeholder-copy"] = args.usePlaceholderCopy;
          }

          const merged = validateAndMergeInterrogationAnswers(
            project.interrogate,
            round,
            mergedRawAnswers,
            project.decode.track ?? "standard",
            {
              usePlaceholderCopy: args.usePlaceholderCopy,
              useBestDefaults: args.useBestDefaults ?? explicitTastePrefs !== undefined,
              isWebUi
            }
          );
          const contractWithTaste =
            resolvedTaste !== undefined
              ? { ...merged.updatedContract, lockedTaste: resolvedTaste }
              : merged.updatedContract;
          ctx.mcpReq.signal.throwIfAborted();
          const updatedState = await stateMachine.recordInterrogation(
            args.projectHandle,
            contractWithTaste
          );
          const gateStatus = await stateMachine.getGateStatus(updatedState.projectHandle);

          const output = {
            mode: "submitted" as const,
            projectHandle: updatedState.projectHandle,
            currentPhase: updatedState.currentPhase,
            round,
            sanitizedAnswers: merged.sanitizedAnswers,
            completedRounds: merged.completedRounds,
            readyForBlueprint: merged.readyForBlueprint,
            ...(resolvedTaste !== undefined
              ? {
                  lockedTaste: resolvedTaste,
                  lockedTasteConfirmation: resolvedTaste.confirmationSummary
                }
              : {}),
            gateStatus: serializeGateStatus(gateStatus)
          };

          return {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            structuredContent: output
          };
        }

        const quickTasteDiscovery =
          round.roundNumber === 1 && resolvedTaste === undefined
            ? buildQuickTasteDiscoveryPrompt(project.decode)
            : undefined;

        const formSchema = buildElicitationFormSchema(round);
        const clientCaps = server.server.getClientCapabilities();

        if (args.preferNativeElicitation && supportsFormElicitation(clientCaps)) {
          try {
            const elicitResult = await ctx.mcpReq.elicitInput(
              {
                mode: "form",
                message: `Round ${round.roundNumber}: ${round.theme}`,
                requestedSchema: formSchema
              },
              { signal: ctx.mcpReq.signal }
            );

            if (elicitResult.action === "accept") {
              const rawContent = elicitResult.content ?? {};
              const merged = validateAndMergeInterrogationAnswers(
                project.interrogate,
                round,
                rawContent,
                project.decode.track ?? "standard",
                {
                  usePlaceholderCopy: args.usePlaceholderCopy,
                  useBestDefaults: args.useBestDefaults,
                  isWebUi
                }
              );
              ctx.mcpReq.signal.throwIfAborted();
              const updatedState = await stateMachine.recordInterrogation(
                args.projectHandle,
                merged.updatedContract
              );
              const gateStatus = await stateMachine.getGateStatus(updatedState.projectHandle);

              const output = {
                mode: "native_elicitation" as const,
                projectHandle: updatedState.projectHandle,
                currentPhase: updatedState.currentPhase,
                round,
                elicitationAction: "accept" as const,
                sanitizedAnswers: merged.sanitizedAnswers,
                completedRounds: merged.completedRounds,
                readyForBlueprint: merged.readyForBlueprint,
                gateStatus: serializeGateStatus(gateStatus)
              };

              return {
                content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
                structuredContent: output
              };
            }

            const gateStatus = await stateMachine.getGateStatus(project.projectHandle);
            const output = {
              mode: "native_elicitation" as const,
              projectHandle: project.projectHandle,
              currentPhase: project.currentPhase,
              round,
              elicitationAction: elicitResult.action,
              gateStatus: serializeGateStatus(gateStatus)
            };

            return {
              content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
              structuredContent: output
            };
          } catch (elicitErr: unknown) {
            if (
              elicitErr instanceof SdkError &&
              elicitErr.code === SdkErrorCode.CapabilityNotSupported
            ) {
              // Fall through to manual_tool_fallback when client lacks elicitation capability.
            } else if (isAbortError(elicitErr, ctx.mcpReq.signal) || ctx.mcpReq.signal.aborted) {
              throw elicitErr;
            } else {
              const rawMsg = elicitErr instanceof Error ? elicitErr.message : String(elicitErr);
              throw new InterrogationError("INVALID_ANSWERS", stripFilesystemPaths(rawMsg));
            }
          }
        }

        const gateStatus = await stateMachine.getGateStatus(project.projectHandle);
        const fallbackOutput = {
          mode: "manual_tool_fallback" as const,
          projectHandle: project.projectHandle,
          currentPhase: project.currentPhase,
          round,
          requestedSchema: formSchema as unknown as Record<string, unknown>,
          ...(quickTasteDiscovery !== undefined ? { quickTasteDiscovery } : {}),
          ...(resolvedTaste !== undefined
            ? {
                lockedTaste: resolvedTaste,
                lockedTasteConfirmation: resolvedTaste.confirmationSummary
              }
            : {}),
          gateStatus: serializeGateStatus(gateStatus)
        };

        return {
          content: [{ type: "text", text: JSON.stringify(fallbackOutput, null, 2) }],
          structuredContent: fallbackOutput
        };
      } catch (err: unknown) {
        return formatToolError(err, ctx.mcpReq.signal);
      }
    }
  );

  server.registerTool(
    "inspect_workspace",
    {
      title: "Inspect Workspace",
      description:
        "Perform a deterministic, read-only, traversal-safe inspection of a workspace directory across all 8 software categories and recommend an adaptive spec track.",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: InspectWorkspaceInputSchema,
      outputSchema: InspectWorkspaceOutputSchema
    },
    async (args) => {
      try {
        const scan = inspectWorkspace(args.workspaceRoot);
        const recommendation = recommendTrack(scan);
        const output = { scan, recommendation };
        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "compile_blueprint",
    {
      title: "Compile EARS Blueprint & Constitution",
      description:
        "Compile deterministic EARS requirements (with OpenSpec brownfield deltas), portable SPEC.md, and category-aware CONSTITUTION.md, persist the BlueprintContract, and advance INTERROGATE -> BLUEPRINT.",
      annotations: {
        readOnlyHint: false,
        idempotentHint: true,
        destructiveHint: false,
        openWorldHint: false
      },
      inputSchema: CompileBlueprintInputSchema,
      outputSchema: CompileBlueprintOutputSchema
    },
    async (args) => {
      try {
        if (
          args.handle !== undefined &&
          args.projectHandle !== undefined &&
          args.handle !== args.projectHandle
        ) {
          throw new StateMachineError(
            "INVALID_INPUT",
            "Conflicting handle and projectHandle values provided."
          );
        }

        const targetHandle = args.handle ?? args.projectHandle;
        if (targetHandle === undefined) {
          throw new StateMachineError("INVALID_HANDLE", "Project handle is required.");
        }

        const project = await stateMachine.getProject(targetHandle);
        if (project.currentPhase !== "INTERROGATE" && project.currentPhase !== "BLUEPRINT") {
          throw new StateMachineError(
            "GATE_BLOCKED",
            `Cannot compile blueprint while project is in phase ${project.currentPhase}; complete research and interrogation first.`
          );
        }

        const gateReasons = evaluateBlueprintGateReasons(project);
        if (gateReasons.length > 0) {
          throw new StateMachineError(
            "GATE_BLOCKED",
            `Cannot advance to BLUEPRINT: ${gateReasons.join(" ")}`
          );
        }

        const cachedManifest =
          project.research !== undefined
            ? verifiedManifestCache.get(`${targetHandle}:${project.research.manifestHash}`)
            : undefined;

        const blueprint = compileBlueprint({
          project,
          ...(cachedManifest !== undefined ? { manifest: cachedManifest } : {}),
          ...(args.mode !== undefined ? { mode: args.mode } : {}),
          ...(args.workspaceSummary !== undefined ? { workspaceSummary: args.workspaceSummary } : {}),
          ...(args.requirements !== undefined ? { requirements: args.requirements } : {}),
          ...(args.outOfScope !== undefined ? { outOfScope: args.outOfScope } : {}),
          ...(args.architectureDecisions !== undefined
            ? { architectureDecisions: args.architectureDecisions }
            : {}),
          ...(args.extraPrinciples !== undefined ? { extraPrinciples: args.extraPrinciples } : {}),
          ...(args.motionChoreography !== undefined
            ? { motionChoreography: args.motionChoreography }
            : {}),
          ...(args.visualAssetPlan !== undefined ? { visualAssetPlan: args.visualAssetPlan } : {})
        });

        const updatedState = await stateMachine.recordBlueprint(targetHandle, blueprint);
        const output = {
          handle: updatedState.projectHandle,
          phase: "BLUEPRINT" as const,
          blueprintHash: blueprint.blueprintHash,
          manifestHash: blueprint.manifestHash,
          requirementCount: blueprint.requirements.length,
          deltaCounts: blueprint.deltaCounts,
          specMarkdown: blueprint.specMarkdown,
          constitutionMarkdown: blueprint.constitutionMarkdown,
          blueprint
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "compile_tasks",
    {
      title: "Compile Executable Micro-Task DAG",
      description:
        "Transform a locked v1 BlueprintContract into a verified, cycle-free, wave-scheduled micro-task DAG (TASKS.json and portable tasks.md), persist TaskGraphContract atomically, and transition BLUEPRINT -> BUILD. Next: implement tasks, pass verify_build_conformance, then pass verify_runtime_execution before declaring completion.",
      annotations: {
        readOnlyHint: false,
        idempotentHint: true,
        destructiveHint: false,
        openWorldHint: false
      },
      inputSchema: CompileTasksInputSchema,
      outputSchema: CompileTasksOutputSchema
    },
    async (args) => {
      try {
        if (
          args.handle !== undefined &&
          args.projectHandle !== undefined &&
          args.handle !== args.projectHandle
        ) {
          throw new StateMachineError(
            "INVALID_INPUT",
            "Conflicting handle and projectHandle values provided."
          );
        }

        const targetHandle = args.handle ?? args.projectHandle;
        if (targetHandle === undefined) {
          throw new StateMachineError("INVALID_HANDLE", "Project handle is required.");
        }

        const project = await stateMachine.getProject(targetHandle);
        const gateReasons = evaluateBuildGateReasons(project);
        if (gateReasons.length > 0) {
          throw new StateMachineError(
            "GATE_BLOCKED",
            `Cannot advance to BUILD: ${gateReasons.join(" ")}`
          );
        }

        const taskGraph = compileTaskGraph({
          project,
          ...(args.tasks !== undefined ? { tasks: args.tasks } : {})
        });

        const updatedState = await stateMachine.recordTaskGraph(targetHandle, taskGraph);
        const output = {
          handle: updatedState.projectHandle,
          phase: "BUILD" as const,
          tasksHash: taskGraph.tasksHash,
          blueprintHash: taskGraph.blueprintHash,
          manifestHash: taskGraph.manifestHash,
          taskCount: taskGraph.tasks.length,
          waveCount: taskGraph.waves.length,
          tasksJson: taskGraph.tasksJson,
          tasksMarkdown: taskGraph.tasksMarkdown,
          taskGraph
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "verify_build_conformance",
    {
      title: "Verify Build Drift & Conformance",
      description:
        "Strictly read-only closed-loop audit of workspace file changes, symlinks, sensitive configs, root dependency manifests, and bounded code hygiene against locked BlueprintContract and TaskGraphContract. Next: once conformance passes, run verify_runtime_execution as the mandatory final live verification gate before declaring completion.",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
        destructiveHint: false,
        openWorldHint: false
      },
      inputSchema: VerifyBuildConformanceInputSchema,
      outputSchema: VerifyBuildConformanceOutputSchema
    },
    async (args) => {
      try {
        if (
          args.handle !== undefined &&
          args.projectHandle !== undefined &&
          args.handle !== args.projectHandle
        ) {
          throw new StateMachineError(
            "INVALID_INPUT",
            "Conflicting handle and projectHandle values provided."
          );
        }

        const targetHandle = args.handle ?? args.projectHandle;
        if (targetHandle === undefined) {
          throw new StateMachineError("INVALID_HANDLE", "Project handle is required.");
        }

        const project = await stateMachine.getProject(targetHandle);
        const report = await verifyBuildConformance({
          project,
          workspaceRoot: args.workspaceRoot,
          ...(args.taskId !== undefined ? { taskId: args.taskId } : {}),
          ...(args.changedFiles !== undefined ? { changedFiles: args.changedFiles } : {}),
          checkStaticHygiene: args.checkStaticHygiene
        });

        const output = {
          handle: project.projectHandle,
          verdict: report.verdict,
          detectionMode: report.detectionMode,
          reportHash: report.reportHash,
          summary: report.summary,
          findings: report.findings,
          fixDirectives: report.fixDirectives,
          reportMarkdown: report.reportMarkdown,
          report
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        return formatToolError(err);
      }
    }
  );

  server.registerTool(
    "verify_runtime_execution",
    {
      title: "Verify Live Runtime & UI Execution",
      description:
        "Mandatory final gate called AFTER verify_build_conformance passes: runs allowlisted build/test tasks with secret-stripped env, boots the app on loopback, and verifies Web UIs via existing headless Chromium/Chrome/Edge CDP. Fix any fixDirectives and re-run until verdict === \"PASS\" and readyToDeclareDone === true before declaring work complete.",
      annotations: {
        readOnlyHint: false,
        idempotentHint: false,
        destructiveHint: false,
        openWorldHint: false
      },
      inputSchema: VerifyRuntimeExecutionToolInputSchema,
      outputSchema: VerifyRuntimeExecutionOutputSchema
    },
    async (args, ctx) => {
      let progressChain = Promise.resolve();
      try {
        ctx.mcpReq.signal.throwIfAborted();
        if (
          args.handle !== undefined &&
          args.projectHandle !== undefined &&
          args.handle !== args.projectHandle
        ) {
          throw new StateMachineError(
            "INVALID_INPUT",
            "Conflicting handle and projectHandle values provided."
          );
        }

        const targetHandle = args.handle ?? args.projectHandle;
        if (targetHandle === undefined) {
          throw new StateMachineError("INVALID_HANDLE", "Project handle is required.");
        }

        const project = await stateMachine.getProject(targetHandle);
        if (project.currentPhase !== "BUILD") {
          throw new StateMachineError(
            "GATE_BLOCKED",
            `Runtime verification requires project phase BUILD; current phase is ${project.currentPhase}.`
          );
        }

        const onProgress = (event: RuntimeProgressEvent): void => {
          const step = RUNTIME_STAGE_PROGRESS[event.stage];
          const safeMsg = sanitizeExternalText(stripFilesystemPaths(event.message), 240);
          progressChain = progressChain
            .then(() => emitProgressNotification(ctx, step, 6, `[${event.stage}] ${safeMsg}`))
            .catch((progressErr: unknown) => {
              if (!isAbortError(progressErr, ctx.mcpReq.signal) && !ctx.mcpReq.signal.aborted) {
                const detail = stripFilesystemPaths(
                  progressErr instanceof Error ? progressErr.message : String(progressErr)
                );
                process.stderr.write(`[${ENGINE_NAME}] Progress notification failed: ${detail}\n`);
              }
            });
        };

        const blueprintCraftTier = isBlueprintContractV1(project.blueprint)
          ? project.blueprint.craftTier
          : undefined;
        const blueprintConstitutionMarkdown = isBlueprintContractV1(project.blueprint)
          ? project.blueprint.constitutionMarkdown
          : undefined;

        const report = await verifyRuntimeExecution(
          {
            projectHandle: targetHandle,
            workspacePath: args.workspacePath,
            mode: args.mode,
            routes: args.routes,
            healthPath: args.healthPath,
            ...(args.serverUrl !== undefined ? { serverUrl: args.serverUrl } : {}),
            ...(args.startScript !== undefined ? { startScript: args.startScript } : {}),
            interactiveSmoke: args.interactiveSmoke,
            ...(args.craftAudit !== undefined ? { craftAudit: args.craftAudit } : {}),
            ...(blueprintCraftTier !== undefined ? { projectCraftTier: blueprintCraftTier } : {}),
            ...(blueprintConstitutionMarkdown !== undefined
              ? { projectConstitutionMarkdown: blueprintConstitutionMarkdown }
              : {}),
            skipBuild: args.skipBuild,
            skipTests: args.skipTests,
            strict: args.strict,
            onProgress
          },
          deps?.runtimeVerifierDeps
        );
        await progressChain;
        ctx.mcpReq.signal.throwIfAborted();

        const blueprintHash = isBlueprintContractV1(project.blueprint)
          ? project.blueprint.blueprintHash
          : undefined;
        const summary: LastRuntimeVerificationSummary = {
          verdict: report.verdict,
          mode: report.resolvedMode,
          checkedAt: new Date().toISOString(),
          runtimeCheckHash: report.runtimeCheckHash,
          ...(blueprintHash !== undefined ? { blueprintHash } : {}),
          readyToDeclareDone: report.readyToDeclareDone,
          serverUrlUsed: report.serverUrlUsed,
          browserStatus: report.browserStatus,
          blockingFailureCount: report.blockingFailures.length
        };

        await stateMachine.recordRuntimeVerification(targetHandle, summary);

        const output = {
          projectHandle: project.projectHandle,
          verdict: report.verdict,
          resolvedMode: report.resolvedMode,
          readyToDeclareDone: report.readyToDeclareDone,
          runtimeCheckHash: report.runtimeCheckHash,
          blockingFailures: report.blockingFailures,
          warnings: report.warnings,
          fixDirectives: report.fixDirectives,
          lastRuntimeVerification: summary,
          report
        };

        return {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output
        };
      } catch (err: unknown) {
        await progressChain;
        return formatToolError(err, ctx.mcpReq.signal);
      }
    }
  );

  server.registerResource(
    "role-catalog-index",
    "spec-role://index",
    {
      title: "Industry Role Catalog Index",
      description:
        "Lightweight progressive-disclosure index of all built-in senior engineering roles.",
      mimeType: "application/json"
    },
    async (uri) => ({
      contents: [
        {
          uri: uri.href,
          mimeType: "application/json",
          text: JSON.stringify(listBuiltInRoleIndex())
        }
      ]
    })
  );

  server.registerResource(
    "role-specification",
    new ResourceTemplate("spec-role://roles/{roleId}", {
      list: async () => ({
        resources: listBuiltInRoleIndex().roles.map((role) => ({
          uri: `spec-role://roles/${role.id}`,
          name: role.id,
          title: role.title,
          description: role.discipline,
          mimeType: "application/json"
        }))
      })
    }),
    {
      title: "Industry Role Specification",
      description:
        "Full expert brief (mission, anti-patterns, must-ask domains, verification gates) for a specific industry role.",
      mimeType: "application/json"
    },
    async (uri, variables) => {
      const rawRoleId = variables["roleId"];
      const roleId = typeof rawRoleId === "string" ? rawRoleId : "";
      const spec = getBuiltInRoleById(roleId);
      if (spec === undefined) {
        throw new ResourceNotFoundError(
          uri.href,
          `Industry role specification not found for "${roleId}".`
        );
      }
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(spec)
          }
        ]
      };
    }
  );

  registerUnifiedMcpBridge(server, {
    layer1ToolsCount: 11,
    env: deps?.proBridge?.env,
    fetchImpl: deps?.proBridge?.fetchImpl,
    timeoutMs: deps?.proBridge?.timeoutMs
  });

  return server;
}
