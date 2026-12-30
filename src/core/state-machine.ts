import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, realpath, rename, unlink, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import {
  BlueprintContractSchema,
  BuildContractSchema,
  DecodeContractSchema,
  InterrogateContractSchema,
  LastRuntimeVerificationSummarySchema,
  LegacyBlueprintContractSchema,
  PHASE_ORDER,
  ProjectHandleSchema,
  ProjectStateSchema,
  ResearchContractSchema,
  TaskGraphContractSchema,
  isBlueprintContractV1,
  isTaskGraphContractV1,
  type InterrogateRound,
  type Phase,
  type ProjectHandle,
  type ProjectState,
  type ProjectTrack
} from "./contracts.js";
import { sanitizeExternalText } from "./sanitize.js";
import { hasUiContentOrExplicitPlaceholder, isWebUiProject } from "./web-craft.js";

export type StateMachineErrorCode =
  | "INVALID_HANDLE"
  | "INVALID_INPUT"
  | "NOT_FOUND"
  | "PATH_TRAVERSAL_BLOCKED"
  | "SYMLINK_REJECTED"
  | "PROJECT_NOT_FOUND"
  | "CORRUPTED_STATE"
  | "PHASE_SKIP_BLOCKED"
  | "INVALID_TRANSITION"
  | "CONTRACT_VALIDATION_FAILED"
  | "BLOCKING_ISSUES_UNRESOLVED"
  | "GATE_BLOCKED"
  | "PERSISTENCE_FAILED";

export class StateMachineError extends Error {
  public readonly code: StateMachineErrorCode;

  public constructor(code: StateMachineErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "StateMachineError";
    this.code = code;
  }
}

export interface GateStatus {
  readonly projectHandle: ProjectHandle;
  readonly currentPhase: Phase;
  readonly nextPhase: Phase | null;
  readonly canAdvance: boolean;
  readonly blockingReasons: readonly string[];
  readonly nextPhaseRequirements: readonly string[];
}

export interface StateMachineFsHooks {
  readonly lstat?: typeof lstat | undefined;
  readonly realpath?: typeof realpath | undefined;
}

export interface ProjectStateMachineOptions {
  readonly dataDir: string;
  readonly fsHooks?: StateMachineFsHooks | undefined;
}

export const MAX_STATE_FILE_BYTES = 4 * 1024 * 1024;

const TRANSIENT_RENAME_ERROR_CODES = new Set(["EPERM", "EACCES", "EBUSY"]);
const RENAME_MAX_ATTEMPTS = 5;
const RENAME_BASE_DELAY_MS = 15;
const WINDOWS_DEVICE_NAMESPACE_RE = /^(?:\\\\|\\\/|\/\/)[.?](?:\\|\/)/;
const WINDOWS_RESERVED_DEVICE_NAME_RE =
  /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00B9\u00B2\u00B3])$/iu;

export function assertSafeDataDirPath(dirPath: string): void {
  if (dirPath.includes("\0")) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not contain null bytes."
    );
  }

  const trimmed = dirPath.trim();
  if (trimmed.length === 0) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not be empty or whitespace-only."
    );
  }

  if (WINDOWS_DEVICE_NAMESPACE_RE.test(trimmed)) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      "Data directory path must not use a Windows device namespace prefix."
    );
  }

  const segments = trimmed.split(/[\\/]+/);
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      continue;
    }
    if (segment.endsWith(" ") || segment.endsWith(".")) {
      throw new StateMachineError(
        "PATH_TRAVERSAL_BLOCKED",
        `Data directory path contains an unsafe trailing space or dot segment: "${segment}".`
      );
    }
    const dotIdx = segment.indexOf(".");
    const baseName = dotIdx >= 0 ? segment.slice(0, dotIdx) : segment;
    if (WINDOWS_RESERVED_DEVICE_NAME_RE.test(baseName)) {
      throw new StateMachineError(
        "PATH_TRAVERSAL_BLOCKED",
        `Data directory path contains a Windows reserved device name: "${segment}".`
      );
    }
  }
}

function getErrorCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { readonly code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function assertNotSymlink(
  targetPath: string,
  lstatFn: typeof lstat = lstat
): Promise<void> {
  try {
    const stats = await lstatFn(targetPath);
    if (stats.isSymbolicLink()) {
      throw new StateMachineError(
        "SYMLINK_REJECTED",
        `Refusing to access symbolic link at ${targetPath}.`
      );
    }
  } catch (err: unknown) {
    if (err instanceof StateMachineError) {
      throw err;
    }
    if (getErrorCode(err) === "ENOENT") {
      return;
    }
    throw new StateMachineError(
      "PERSISTENCE_FAILED",
      `Failed to inspect state file metadata at ${targetPath}.`,
      err
    );
  }
}

function normalizeResolvedPathForComparison(p: string): string {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

function isWindowsShortNamePath(targetPath: string): boolean {
  return process.platform === "win32" && /(?:^|[\\/])[^\\/]*~\d+(?:[\\/]|$)/.test(targetPath);
}

async function assertAncestorsNotSymlink(
  startDir: string,
  lstatFn: typeof lstat,
  stopOnFirstExisting: boolean
): Promise<void> {
  let current = startDir;
  while (true) {
    try {
      const ancestorStats = await lstatFn(current);
      if (ancestorStats.isSymbolicLink()) {
        throw new StateMachineError(
          "SYMLINK_REJECTED",
          `Refusing to access symbolic link ancestor directory at ${current}.`
        );
      }
      if (stopOnFirstExisting) {
        break;
      }
    } catch (err: unknown) {
      if (err instanceof StateMachineError) {
        throw err;
      }
      if (getErrorCode(err) !== "ENOENT") {
        throw new StateMachineError(
          "PERSISTENCE_FAILED",
          `Failed to inspect ancestor directory metadata at ${current}.`,
          err
        );
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
}

async function assertSafeBaseDirectory(
  baseDir: string,
  fsHooks?: StateMachineFsHooks
): Promise<void> {
  const lstatFn = fsHooks?.lstat ?? lstat;
  const realpathFn = fsHooks?.realpath ?? realpath;

  let baseExists = false;
  try {
    const stats = await lstatFn(baseDir);
    if (stats.isSymbolicLink()) {
      throw new StateMachineError(
        "SYMLINK_REJECTED",
        `Refusing to access symbolic link directory at ${baseDir}.`
      );
    }
    baseExists = true;
  } catch (err: unknown) {
    if (err instanceof StateMachineError) {
      throw err;
    }
    if (getErrorCode(err) !== "ENOENT") {
      throw new StateMachineError(
        "PERSISTENCE_FAILED",
        `Failed to inspect data directory metadata at ${baseDir}.`,
        err
      );
    }
  }

  if (baseExists) {
    const resolvedReal = await realpathFn(baseDir);
    if (
      normalizeResolvedPathForComparison(resolvedReal) !==
      normalizeResolvedPathForComparison(baseDir)
    ) {
      // Windows 8.3 short names (e.g. RUNNER~1) expand under realpath without being symlinks.
      if (isWindowsShortNamePath(baseDir)) {
        await assertAncestorsNotSymlink(path.dirname(baseDir), lstatFn, false);
        return;
      }
      throw new StateMachineError(
        "SYMLINK_REJECTED",
        `Data directory ${baseDir} resolves through a symbolic link.`
      );
    }
    return;
  }

  await assertAncestorsNotSymlink(path.dirname(baseDir), lstatFn, true);
}

export async function resolveSafeStatePath(
  dataDir: string,
  handle: unknown,
  fsHooks?: StateMachineFsHooks
): Promise<string> {
  assertSafeDataDirPath(dataDir);

  const parsedHandle = ProjectHandleSchema.safeParse(handle);
  if (!parsedHandle.success) {
    throw new StateMachineError(
      "INVALID_HANDLE",
      `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
    );
  }

  const baseDir = path.resolve(dataDir);
  const targetPath = path.resolve(baseDir, `${parsedHandle.data}.json`);
  const rel = path.relative(baseDir, targetPath);

  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new StateMachineError(
      "PATH_TRAVERSAL_BLOCKED",
      `Resolved path escapes data directory for handle ${parsedHandle.data}.`
    );
  }

  await assertSafeBaseDirectory(baseDir, fsHooks);
  await assertNotSymlink(targetPath, fsHooks?.lstat ?? lstat);
  return targetPath;
}

export async function atomicWriteJson(targetPath: string, data: unknown): Promise<void> {
  const dir = path.dirname(targetPath);
  await mkdir(dir, { recursive: true });
  await assertNotSymlink(targetPath);

  const baseName = path.basename(targetPath, ".json");
  const tmpPath = path.join(dir, `${baseName}.${randomUUID()}.tmp`);
  const serialized = `${JSON.stringify(data, null, 2)}\n`;

  let fileHandle: FileHandle | undefined;
  let renamed = false;

  try {
    fileHandle = await open(tmpPath, "wx");
    await fileHandle.writeFile(serialized, { encoding: "utf8" });
    await fileHandle.sync();
  } catch (err: unknown) {
    if (fileHandle !== undefined) {
      try {
        await fileHandle.close();
      } catch (closeErr: unknown) {
        process.stderr.write(
          `[state-machine] Failed to close temp file ${tmpPath}: ${String(closeErr)}\n`
        );
      }
      fileHandle = undefined;
    }
    try {
      await unlink(tmpPath);
    } catch (unlinkErr: unknown) {
      if (getErrorCode(unlinkErr) !== "ENOENT") {
        process.stderr.write(
          `[state-machine] Failed to clean up temp file ${tmpPath}: ${String(unlinkErr)}\n`
        );
      }
    }
    if (err instanceof StateMachineError) {
      throw err;
    }
    throw new StateMachineError(
      "PERSISTENCE_FAILED",
      `Failed to write temporary state file ${tmpPath}.`,
      err
    );
  }

  try {
    await fileHandle.close();
    fileHandle = undefined;

    for (let attempt = 0; attempt < RENAME_MAX_ATTEMPTS; attempt += 1) {
      try {
        await rename(tmpPath, targetPath);
        renamed = true;
        break;
      } catch (err: unknown) {
        const code = getErrorCode(err);
        const isLastAttempt = attempt === RENAME_MAX_ATTEMPTS - 1;
        if (code !== undefined && TRANSIENT_RENAME_ERROR_CODES.has(code) && !isLastAttempt) {
          const delayMs = RENAME_BASE_DELAY_MS * 2 ** attempt;
          await sleep(delayMs);
          continue;
        }
        throw new StateMachineError(
          "PERSISTENCE_FAILED",
          `Failed to atomically rename ${tmpPath} to ${targetPath}.`,
          err
        );
      }
    }
  } finally {
    if (!renamed) {
      try {
        await unlink(tmpPath);
      } catch (unlinkErr: unknown) {
        if (getErrorCode(unlinkErr) !== "ENOENT") {
          process.stderr.write(
            `[state-machine] Failed to clean up temp file ${tmpPath}: ${String(unlinkErr)}\n`
          );
        }
      }
    }
  }
}

function getNextPhaseRequirements(
  nextPhase: Phase | null,
  track: ProjectTrack = "standard"
): readonly string[] {
  switch (nextPhase) {
    case "RESEARCH":
      return [
        "manifestHash (64-char lowercase hex SHA-256)",
        "verifiedAt (ISO-8601 datetime)",
        "adaptersRun (non-empty array of adapter identifiers)",
        "blockingIssues (array of resolved/unresolved blocking issues)"
      ];
    case "INTERROGATE":
      return [
        "All blockingIssues in research must have resolved === true",
        "rounds (non-empty array of { round, questions, answers })",
        "lockedRequirements (non-empty array of requirement strings)",
        "userConfirmed (literal true)"
      ];
    case "BLUEPRINT":
      return [
        "All blockingIssues in research must have resolved === true",
        track === "quick"
          ? "Interrogation round 1 must be completed before BLUEPRINT (quick track)"
          : "All 3 interrogation rounds (1, 2, 3) must be completed before BLUEPRINT",
        "BlueprintContract compiled via compile_blueprint (EARS requirements, SPEC.md, CONSTITUTION.md)"
      ];
    case "BUILD":
      return [
        "Valid v1 BlueprintContract compiled with zero unresolved blockingIssues",
        "TaskGraphContract compiled via compile_tasks (TASKS.json, tasks.md, 100% REQ coverage)"
      ];
    case "DECODE":
    case null:
      return [];
  }
}

export function getRequiredInterrogationRounds(
  track: ProjectTrack = "standard"
): readonly number[] {
  return track === "quick" ? [1] : [1, 2, 3];
}

export function getMissingInterrogationRounds(state: ProjectState): number[] {
  const track = state.decode.track ?? "standard";
  const required = getRequiredInterrogationRounds(track);
  const completed = new Set((state.interrogate?.rounds ?? []).map((entry) => entry.round));
  return required.filter((round) => !completed.has(round));
}

export function evaluateBlueprintGateReasons(state: ProjectState): string[] {
  const reasons: string[] = [];
  if (state.research === undefined) {
    reasons.push("Research contract has not been recorded.");
  } else {
    for (const issue of state.research.blockingIssues) {
      if (!issue.resolved) {
        reasons.push(`[${issue.severity}] ${issue.id} (${issue.target}): ${issue.message}`);
      }
    }
  }

  const track = state.decode.track ?? "standard";
  const missingRounds = getMissingInterrogationRounds(state);
  if (missingRounds.length > 0) {
    const requiredCount = getRequiredInterrogationRounds(track).length;
    reasons.push(
      `${requiredCount === 1 ? "Interrogation round 1" : "All 3 interrogation rounds"} must be completed before BLUEPRINT (missing round(s): ${missingRounds.join(", ")}).`
    );
  }

  if (
    state.interrogate !== undefined &&
    isWebUiProject(state) &&
    !hasUiContentOrExplicitPlaceholder(state)
  ) {
    reasons.push(
      "UI/showcase project requires real user content (name, projects, contact destination) or explicit usePlaceholderCopy: true before unlocking compile_blueprint."
    );
  }

  return reasons;
}

export function evaluateBuildGateReasons(state: ProjectState): string[] {
  const reasons: string[] = [];

  if (state.currentPhase !== "BLUEPRINT" && state.currentPhase !== "BUILD") {
    reasons.push(
      `Project must be in BLUEPRINT or BUILD phase before building tasks (current phase: ${state.currentPhase}).`
    );
  }

  if (state.research === undefined) {
    reasons.push("Research contract has not been recorded.");
  } else {
    for (const issue of state.research.blockingIssues) {
      if (!issue.resolved) {
        reasons.push(`[${issue.severity}] ${issue.id} (${issue.target}): ${issue.message}`);
      }
    }
  }

  const track = state.decode.track ?? "standard";
  const missingRounds = getMissingInterrogationRounds(state);
  if (missingRounds.length > 0) {
    const requiredCount = getRequiredInterrogationRounds(track).length;
    reasons.push(
      `${requiredCount === 1 ? "Interrogation round 1" : "All 3 interrogation rounds"} must be completed before BUILD (missing round(s): ${missingRounds.join(", ")}).`
    );
  }

  if (!isBlueprintContractV1(state.blueprint)) {
    reasons.push(
      "A compiled v1 BlueprintContract (via compile_blueprint) is required before advancing to BUILD."
    );
  } else {
    if (state.research !== undefined && state.blueprint.manifestHash !== state.research.manifestHash) {
      reasons.push(
        `Blueprint manifestHash (${state.blueprint.manifestHash}) is stale compared to project research manifestHash (${state.research.manifestHash}).`
      );
    }
    if (state.blueprint.projectHandle !== state.projectHandle) {
      reasons.push(
        `Blueprint projectHandle (${state.blueprint.projectHandle}) does not match target project ${state.projectHandle}.`
      );
    }
  }

  return reasons;
}

function isBlueprintChanged(
  existing: ProjectState["blueprint"],
  incoming: NonNullable<ProjectState["blueprint"]>
): boolean {
  if (existing === undefined) {
    return true;
  }
  if (!isBlueprintContractV1(existing) || !isBlueprintContractV1(incoming)) {
    return true;
  }
  return existing.blueprintHash !== incoming.blueprintHash;
}

function assertSequentialInterrogationRounds(rounds: readonly InterrogateRound[]): void {
  const seen = new Set<number>();
  for (const entry of rounds) {
    if (entry.round !== 1 && entry.round !== 2 && entry.round !== 3) {
      throw new StateMachineError(
        "INVALID_INPUT",
        `Interrogation round must be 1, 2, or 3; received ${entry.round}.`
      );
    }
    if (seen.has(entry.round)) {
      throw new StateMachineError(
        "INVALID_INPUT",
        `Duplicate interrogation round ${entry.round} in interrogation contract.`
      );
    }
    seen.add(entry.round);
  }

  for (const roundNumber of seen) {
    if (roundNumber > 1 && !seen.has(roundNumber - 1)) {
      throw new StateMachineError(
        "GATE_BLOCKED",
        `Cannot record interrogation round ${roundNumber} before round ${roundNumber - 1}.`
      );
    }
  }
}

export class ProjectStateMachine {
  private readonly dataDir: string;
  private readonly fsHooks: StateMachineFsHooks | undefined;
  private readonly mutexes = new Map<string, Promise<void>>();

  public constructor(options: ProjectStateMachineOptions) {
    assertSafeDataDirPath(options.dataDir);
    this.dataDir = options.dataDir;
    this.fsHooks = options.fsHooks;
  }

  private async withHandleLock<T>(handle: ProjectHandle, operation: () => Promise<T>): Promise<T> {
    const previous = this.mutexes.get(handle) ?? Promise.resolve();
    let releaseCurrent!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseCurrent = resolve;
    });
    const tail = previous.then(
      () => current,
      () => current
    );
    this.mutexes.set(handle, tail);

    await previous.then(
      () => undefined,
      () => undefined
    );

    try {
      return await operation();
    } finally {
      releaseCurrent();
      if (this.mutexes.get(handle) === tail) {
        this.mutexes.delete(handle);
      }
    }
  }

  private async readStateFromDisk(handle: ProjectHandle): Promise<ProjectState> {
    const targetPath = await resolveSafeStatePath(this.dataDir, handle, this.fsHooks);
    const openFlags =
      typeof constants.O_NOFOLLOW === "number"
        ? constants.O_RDONLY | constants.O_NOFOLLOW
        : constants.O_RDONLY;

    let fileHandle: FileHandle;
    try {
      fileHandle = await open(targetPath, openFlags);
    } catch (err: unknown) {
      const code = getErrorCode(err);
      if (code === "ENOENT") {
        throw new StateMachineError("PROJECT_NOT_FOUND", `Project ${handle} does not exist.`, err);
      }
      if (code === "ELOOP") {
        throw new StateMachineError(
          "SYMLINK_REJECTED",
          `Refusing to access symbolic link at ${targetPath}.`,
          err
        );
      }
      throw new StateMachineError(
        "PERSISTENCE_FAILED",
        `Failed to read state file for project ${handle}.`,
        err
      );
    }

    let rawContent: string;
    try {
      const stats = await fileHandle.stat();
      if (!stats.isFile()) {
        throw new StateMachineError(
          "CORRUPTED_STATE",
          `State path for project ${handle} is not a regular file.`
        );
      }
      if (stats.size > MAX_STATE_FILE_BYTES) {
        throw new StateMachineError(
          "CORRUPTED_STATE",
          `State file for project ${handle} exceeds maximum size of ${MAX_STATE_FILE_BYTES} bytes.`
        );
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      const chunkSize = 64 * 1024;
      while (true) {
        const remaining = MAX_STATE_FILE_BYTES + 1 - totalBytes;
        const toRead = Math.min(chunkSize, remaining);
        if (toRead <= 0) {
          break;
        }
        const buf = Buffer.allocUnsafe(toRead);
        const { bytesRead } = await fileHandle.read(buf, 0, toRead, null);
        if (bytesRead === 0) {
          break;
        }
        totalBytes += bytesRead;
        if (totalBytes > MAX_STATE_FILE_BYTES) {
          throw new StateMachineError(
            "CORRUPTED_STATE",
            `State file for project ${handle} exceeds maximum size of ${MAX_STATE_FILE_BYTES} bytes.`
          );
        }
        chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
      }

      rawContent = Buffer.concat(chunks, totalBytes).toString("utf8");
    } finally {
      try {
        await fileHandle.close();
      } catch (closeErr: unknown) {
        process.stderr.write(
          `[state-machine] Failed to close state file ${targetPath}: ${String(closeErr)}\n`
        );
      }
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawContent) as unknown;
    } catch (err: unknown) {
      throw new StateMachineError(
        "CORRUPTED_STATE",
        `State file for project ${handle} contains invalid JSON.`,
        err
      );
    }

    const validated = ProjectStateSchema.safeParse(parsedJson);
    if (!validated.success) {
      throw new StateMachineError(
        "CORRUPTED_STATE",
        `State file for project ${handle} failed schema validation: ${validated.error.message}`
      );
    }

    return validated.data;
  }

  public async createProject(decodeInput: unknown): Promise<ProjectState> {
    const parsedDecode = DecodeContractSchema.safeParse(decodeInput);
    if (!parsedDecode.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `DECODE contract validation failed: ${parsedDecode.error.message}`
      );
    }

    const handle = ProjectHandleSchema.parse(randomUUID().toLowerCase());
    const now = new Date().toISOString();

    const initialState = ProjectStateSchema.parse({
      schemaVersion: 1,
      projectHandle: handle,
      currentPhase: "DECODE",
      createdAt: now,
      updatedAt: now,
      decode: parsedDecode.data,
      history: [
        {
          from: null,
          to: "DECODE",
          timestamp: now
        }
      ]
    });

    return this.withHandleLock(handle, async () => {
      const targetPath = await resolveSafeStatePath(this.dataDir, handle, this.fsHooks);
      await atomicWriteJson(targetPath, initialState);
      return initialState;
    });
  }

  public async getProject(handle: unknown): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }
    return this.readStateFromDisk(parsedHandle.data);
  }

  public async recordResearch(
    handle: unknown,
    researchInput: unknown,
    options?: { readonly signal?: AbortSignal | undefined }
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const parsedResearch = ResearchContractSchema.safeParse(researchInput);
    if (!parsedResearch.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `RESEARCH contract validation failed: ${parsedResearch.error.message}`
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      options?.signal?.throwIfAborted();
      const state = await this.readStateFromDisk(validHandle);
      if (state.currentPhase !== "DECODE" && state.currentPhase !== "RESEARCH") {
        throw new StateMachineError(
          "INVALID_TRANSITION",
          `Cannot record research while project is in phase ${state.currentPhase}.`
        );
      }

      const now = new Date().toISOString();
      const nextHistory =
        state.currentPhase === "DECODE"
          ? [
              ...state.history,
              {
                from: "DECODE" as const,
                to: "RESEARCH" as const,
                timestamp: now
              }
            ]
          : state.history;

      const updatedState = ProjectStateSchema.parse({
        ...state,
        currentPhase: "RESEARCH",
        updatedAt: now,
        research: parsedResearch.data,
        history: nextHistory
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      options?.signal?.throwIfAborted();
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async resolveBlockingIssue(
    projectHandle: unknown,
    input: { readonly issueId: string; readonly resolutionNote: string }
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(projectHandle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const sanitizedIssueId = sanitizeExternalText(input.issueId, 160);
    if (sanitizedIssueId.length === 0) {
      throw new StateMachineError(
        "INVALID_INPUT",
        "Blocking issue ID must be a non-empty string."
      );
    }

    const sanitizedNote = sanitizeExternalText(input.resolutionNote, 512);
    const nonWhitespaceCount = sanitizedNote.replace(/\s+/g, "").length;
    const alphanumericCount = (sanitizedNote.match(/[\p{L}\p{N}]/gu) ?? []).length;
    if (nonWhitespaceCount < 10 || alphanumericCount < 6) {
      throw new StateMachineError(
        "INVALID_INPUT",
        "Resolution note must contain at least 10 non-whitespace characters and 6 alphanumeric characters."
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      if (state.currentPhase !== "RESEARCH") {
        throw new StateMachineError(
          "INVALID_TRANSITION",
          `Cannot resolve blocking issues while project is in phase ${state.currentPhase}.`
        );
      }

      if (state.research === undefined) {
        throw new StateMachineError(
          "INVALID_TRANSITION",
          "Cannot resolve blocking issues without recorded research."
        );
      }

      const targetIndex = state.research.blockingIssues.findIndex(
        (issue) => issue.id === sanitizedIssueId
      );
      if (targetIndex === -1) {
        throw new StateMachineError(
          "NOT_FOUND",
          `Blocking issue "${sanitizedIssueId}" was not found in project research.`
        );
      }

      const targetIssue = state.research.blockingIssues[targetIndex];
      if (targetIssue?.resolved === true) {
        throw new StateMachineError("INVALID_INPUT", "Blocking issue is already resolved.");
      }

      const updatedIssues = state.research.blockingIssues.map((issue, index) =>
        index === targetIndex
          ? {
              ...issue,
              resolved: true,
              resolutionNote: sanitizedNote
            }
          : issue
      );

      const now = new Date().toISOString();
      const updatedState = ProjectStateSchema.parse({
        ...state,
        updatedAt: now,
        research: {
          ...state.research,
          blockingIssues: updatedIssues
        }
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async recordInterrogation(
    projectHandle: unknown,
    interrogationContract: unknown
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(projectHandle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const parsedContract = InterrogateContractSchema.safeParse(interrogationContract);
    if (!parsedContract.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `INTERROGATE contract validation failed: ${parsedContract.error.message}`
      );
    }

    assertSequentialInterrogationRounds(parsedContract.data.rounds);

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      if (state.currentPhase !== "RESEARCH" && state.currentPhase !== "INTERROGATE") {
        throw new StateMachineError(
          "INVALID_TRANSITION",
          `Cannot record interrogation while project is in phase ${state.currentPhase}.`
        );
      }

      if (state.research === undefined) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          "Cannot record interrogation without recorded research."
        );
      }

      const unresolved = state.research.blockingIssues.filter((issue) => !issue.resolved);
      if (unresolved.length > 0) {
        const summary = unresolved.map((issue) => `${issue.id} (${issue.target})`).join(", ");
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Cannot advance to INTERROGATE with unresolved blocking issues: ${summary}`
        );
      }

      const now = new Date().toISOString();
      const nextHistory =
        state.currentPhase === "RESEARCH"
          ? [
              ...state.history,
              {
                from: "RESEARCH" as const,
                to: "INTERROGATE" as const,
                timestamp: now
              }
            ]
          : state.history;

      const updatedState = ProjectStateSchema.parse({
        ...state,
        currentPhase: "INTERROGATE",
        updatedAt: now,
        interrogate: parsedContract.data,
        history: nextHistory
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async recordBlueprint(
    handle: unknown,
    blueprintInput: unknown
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const parsedBlueprint = BlueprintContractSchema.safeParse(blueprintInput);
    if (!parsedBlueprint.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `BLUEPRINT contract validation failed: ${parsedBlueprint.error.message}`
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      if (state.currentPhase !== "INTERROGATE" && state.currentPhase !== "BLUEPRINT") {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Cannot record blueprint while project is in phase ${state.currentPhase}; complete research and interrogation first.`
        );
      }

      const gateReasons = evaluateBlueprintGateReasons(state);
      if (gateReasons.length > 0) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Cannot advance to BLUEPRINT: ${gateReasons.join(" ")}`
        );
      }

      if (state.research === undefined) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          "Cannot record blueprint without a verified research manifest."
        );
      }

      if (parsedBlueprint.data.manifestHash !== state.research.manifestHash) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Blueprint manifestHash (${parsedBlueprint.data.manifestHash}) is stale compared to project research manifestHash (${state.research.manifestHash}).`
        );
      }

      if (parsedBlueprint.data.projectHandle !== state.projectHandle) {
        throw new StateMachineError(
          "CONTRACT_VALIDATION_FAILED",
          `Blueprint projectHandle (${parsedBlueprint.data.projectHandle}) does not match target project ${state.projectHandle}.`
        );
      }

      const now = new Date().toISOString();
      const nextHistory =
        state.currentPhase === "INTERROGATE"
          ? [
              ...state.history,
              {
                from: "INTERROGATE" as const,
                to: "BLUEPRINT" as const,
                timestamp: now
              }
            ]
          : state.history;

      const { taskGraph: _tg, build: _b, lastRuntimeVerification: _lrv, ...strippedState } = state;
      const baseState = isBlueprintChanged(state.blueprint, parsedBlueprint.data)
        ? strippedState
        : state;

      const updatedState = ProjectStateSchema.parse({
        ...baseState,
        currentPhase: "BLUEPRINT",
        updatedAt: now,
        blueprint: parsedBlueprint.data,
        history: nextHistory
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async recordTaskGraph(
    handle: unknown,
    taskGraphInput: unknown
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const parsedTaskGraph = TaskGraphContractSchema.safeParse(taskGraphInput);
    if (!parsedTaskGraph.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `TaskGraph contract validation failed: ${parsedTaskGraph.error.message}`
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      const gateReasons = evaluateBuildGateReasons(state);
      if (gateReasons.length > 0) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Cannot advance to BUILD: ${gateReasons.join(" ")}`
        );
      }

      if (state.research === undefined || !isBlueprintContractV1(state.blueprint)) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          "Cannot record task graph without verified research and a compiled v1 BlueprintContract."
        );
      }

      if (parsedTaskGraph.data.projectHandle !== state.projectHandle) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `TaskGraph projectHandle (${parsedTaskGraph.data.projectHandle}) does not match target project ${state.projectHandle}.`
        );
      }

      if (parsedTaskGraph.data.manifestHash !== state.research.manifestHash) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `TaskGraph manifestHash (${parsedTaskGraph.data.manifestHash}) is stale compared to project research manifestHash (${state.research.manifestHash}).`
        );
      }

      if (parsedTaskGraph.data.blueprintHash !== state.blueprint.blueprintHash) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `TaskGraph blueprintHash (${parsedTaskGraph.data.blueprintHash}) is stale compared to project blueprintHash (${state.blueprint.blueprintHash}).`
        );
      }

      const now = new Date().toISOString();
      const nextHistory =
        state.currentPhase === "BLUEPRINT"
          ? [
              ...state.history,
              {
                from: "BLUEPRINT" as const,
                to: "BUILD" as const,
                timestamp: now
              }
            ]
          : state.history;

      const updatedState = ProjectStateSchema.parse({
        ...state,
        currentPhase: "BUILD",
        updatedAt: now,
        taskGraph: parsedTaskGraph.data,
        history: nextHistory
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async recordRuntimeVerification(
    handle: unknown,
    summaryInput: unknown
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const parsedSummary = LastRuntimeVerificationSummarySchema.safeParse(summaryInput);
    if (!parsedSummary.success) {
      throw new StateMachineError(
        "CONTRACT_VALIDATION_FAILED",
        `Runtime verification summary validation failed: ${parsedSummary.error.message}`
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      if (state.currentPhase !== "BUILD") {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Cannot record runtime verification while project is in phase ${state.currentPhase}; reach BUILD phase first.`
        );
      }

      if (
        parsedSummary.data.blueprintHash !== undefined &&
        isBlueprintContractV1(state.blueprint) &&
        parsedSummary.data.blueprintHash !== state.blueprint.blueprintHash
      ) {
        throw new StateMachineError(
          "GATE_BLOCKED",
          `Runtime verification blueprintHash (${parsedSummary.data.blueprintHash}) is stale compared to project blueprintHash (${state.blueprint.blueprintHash}).`
        );
      }

      const now = new Date().toISOString();
      const updatedState = ProjectStateSchema.parse({
        ...state,
        updatedAt: now,
        lastRuntimeVerification: parsedSummary.data
      });

      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, updatedState);
      return updatedState;
    });
  }

  public async advancePhase(
    handle: unknown,
    targetPhase: Phase,
    payload: unknown
  ): Promise<ProjectState> {
    const parsedHandle = ProjectHandleSchema.safeParse(handle);
    if (!parsedHandle.success) {
      throw new StateMachineError(
        "INVALID_HANDLE",
        `Invalid project handle: ${parsedHandle.error.issues[0]?.message ?? "must be a lowercase UUIDv4."}`
      );
    }

    const validHandle = parsedHandle.data;
    return this.withHandleLock(validHandle, async () => {
      const state = await this.readStateFromDisk(validHandle);
      const currentIndex = PHASE_ORDER.indexOf(state.currentPhase);
      const targetIndex = PHASE_ORDER.indexOf(targetPhase);

      if (targetIndex === -1) {
        throw new StateMachineError("INVALID_TRANSITION", `Unknown target phase: ${String(targetPhase)}.`);
      }

      if (targetIndex <= currentIndex) {
        throw new StateMachineError(
          "INVALID_TRANSITION",
          `Cannot transition from ${state.currentPhase} to ${targetPhase}.`
        );
      }

      if (targetIndex > currentIndex + 1) {
        throw new StateMachineError(
          "PHASE_SKIP_BLOCKED",
          `Cannot skip from ${state.currentPhase} directly to ${targetPhase}.`
        );
      }

      const now = new Date().toISOString();
      let candidateState: unknown;

      switch (targetPhase) {
        case "RESEARCH": {
          const parsed = ResearchContractSchema.safeParse(payload);
          if (!parsed.success) {
            throw new StateMachineError(
              "CONTRACT_VALIDATION_FAILED",
              `RESEARCH contract validation failed: ${parsed.error.message}`
            );
          }
          candidateState = {
            ...state,
            currentPhase: "RESEARCH",
            updatedAt: now,
            research: parsed.data,
            history: [...state.history, { from: state.currentPhase, to: "RESEARCH", timestamp: now }]
          };
          break;
        }
        case "INTERROGATE": {
          const unresolved =
            state.research?.blockingIssues.filter((issue) => !issue.resolved) ?? [];
          if (state.research === undefined || unresolved.length > 0) {
            const summary = unresolved.map((issue) => `${issue.id} (${issue.target})`).join(", ");
            throw new StateMachineError(
              "BLOCKING_ISSUES_UNRESOLVED",
              state.research === undefined
                ? "Cannot advance to INTERROGATE without recorded research."
                : `Cannot advance to INTERROGATE with unresolved blocking issues: ${summary}`
            );
          }

          const parsed = InterrogateContractSchema.safeParse(payload);
          if (!parsed.success) {
            throw new StateMachineError(
              "CONTRACT_VALIDATION_FAILED",
              `INTERROGATE contract validation failed: ${parsed.error.message}`
            );
          }
          assertSequentialInterrogationRounds(parsed.data.rounds);
          candidateState = {
            ...state,
            currentPhase: "INTERROGATE",
            updatedAt: now,
            interrogate: parsed.data,
            history: [
              ...state.history,
              { from: state.currentPhase, to: "INTERROGATE", timestamp: now }
            ]
          };
          break;
        }
        case "BLUEPRINT": {
          const gateReasons = evaluateBlueprintGateReasons(state);
          if (gateReasons.length > 0) {
            throw new StateMachineError(
              "GATE_BLOCKED",
              `Cannot advance to BLUEPRINT: ${gateReasons.join(" ")}`
            );
          }

          const parsed = z
            .union([BlueprintContractSchema, LegacyBlueprintContractSchema])
            .safeParse(payload);
          if (!parsed.success) {
            throw new StateMachineError(
              "CONTRACT_VALIDATION_FAILED",
              `BLUEPRINT contract validation failed: ${parsed.error.message}`
            );
          }

          if (isBlueprintContractV1(parsed.data)) {
            if (
              state.research === undefined ||
              parsed.data.manifestHash !== state.research.manifestHash
            ) {
              throw new StateMachineError(
                "GATE_BLOCKED",
                `Blueprint manifestHash (${parsed.data.manifestHash}) is stale compared to project research manifestHash (${state.research?.manifestHash ?? "none"}).`
              );
            }
            if (parsed.data.projectHandle !== state.projectHandle) {
              throw new StateMachineError(
                "CONTRACT_VALIDATION_FAILED",
                `Blueprint projectHandle (${parsed.data.projectHandle}) does not match target project ${state.projectHandle}.`
              );
            }
          }

          const { taskGraph: _tg, build: _b, lastRuntimeVerification: _lrv, ...strippedState } = state;
          const baseState = isBlueprintChanged(state.blueprint, parsed.data)
            ? strippedState
            : state;

          candidateState = {
            ...baseState,
            currentPhase: "BLUEPRINT",
            updatedAt: now,
            blueprint: parsed.data,
            history: [
              ...state.history,
              { from: state.currentPhase, to: "BLUEPRINT", timestamp: now }
            ]
          };
          break;
        }
        case "BUILD": {
          const gateReasons = evaluateBuildGateReasons(state);
          if (gateReasons.length > 0) {
            throw new StateMachineError(
              "GATE_BLOCKED",
              `Cannot advance to BUILD: ${gateReasons.join(" ")}`
            );
          }

          const parsed = z
            .union([TaskGraphContractSchema, BuildContractSchema])
            .safeParse(payload);
          if (!parsed.success) {
            throw new StateMachineError(
              "CONTRACT_VALIDATION_FAILED",
              `BUILD contract validation failed: ${parsed.error.message}`
            );
          }

          if (isTaskGraphContractV1(parsed.data)) {
            if (state.research === undefined || !isBlueprintContractV1(state.blueprint)) {
              throw new StateMachineError(
                "GATE_BLOCKED",
                "Cannot advance to BUILD without verified research and a compiled v1 BlueprintContract."
              );
            }
            if (parsed.data.projectHandle !== state.projectHandle) {
              throw new StateMachineError(
                "GATE_BLOCKED",
                `TaskGraph projectHandle (${parsed.data.projectHandle}) does not match target project ${state.projectHandle}.`
              );
            }
            if (parsed.data.manifestHash !== state.research.manifestHash) {
              throw new StateMachineError(
                "GATE_BLOCKED",
                `TaskGraph manifestHash (${parsed.data.manifestHash}) is stale compared to project research manifestHash (${state.research.manifestHash}).`
              );
            }
            if (parsed.data.blueprintHash !== state.blueprint.blueprintHash) {
              throw new StateMachineError(
                "GATE_BLOCKED",
                `TaskGraph blueprintHash (${parsed.data.blueprintHash}) is stale compared to project blueprintHash (${state.blueprint.blueprintHash}).`
              );
            }
            candidateState = {
              ...state,
              currentPhase: "BUILD",
              updatedAt: now,
              taskGraph: parsed.data,
              history: [...state.history, { from: state.currentPhase, to: "BUILD", timestamp: now }]
            };
          } else {
            candidateState = {
              ...state,
              currentPhase: "BUILD",
              updatedAt: now,
              build: parsed.data,
              history: [...state.history, { from: state.currentPhase, to: "BUILD", timestamp: now }]
            };
          }
          break;
        }
        case "DECODE": {
          throw new StateMachineError(
            "INVALID_TRANSITION",
            `Cannot transition to initial phase DECODE.`
          );
        }
      }

      const validatedState = ProjectStateSchema.parse(candidateState);
      const targetPath = await resolveSafeStatePath(this.dataDir, validHandle, this.fsHooks);
      await atomicWriteJson(targetPath, validatedState);
      return validatedState;
    });
  }

  public async getGateStatus(handle: unknown): Promise<GateStatus> {
    const state = await this.getProject(handle);
    const currentIndex = PHASE_ORDER.indexOf(state.currentPhase);
    const nextPhase = PHASE_ORDER[currentIndex + 1] ?? null;

    const blockingReasons: string[] = [];

    if (nextPhase === null) {
      blockingReasons.push("Project has reached the final BUILD phase.");
    } else if (state.currentPhase === "RESEARCH") {
      if (state.research === undefined) {
        blockingReasons.push("Research contract has not been recorded.");
      } else {
        for (const issue of state.research.blockingIssues) {
          if (!issue.resolved) {
            blockingReasons.push(
              `[${issue.severity}] ${issue.id} (${issue.target}): ${issue.message}`
            );
          }
        }
      }
    } else if (state.currentPhase === "INTERROGATE") {
      blockingReasons.push(...evaluateBlueprintGateReasons(state));
    } else if (state.currentPhase === "BLUEPRINT") {
      blockingReasons.push(...evaluateBuildGateReasons(state));
    }

    return {
      projectHandle: state.projectHandle,
      currentPhase: state.currentPhase,
      nextPhase,
      canAdvance: nextPhase !== null && blockingReasons.length === 0,
      blockingReasons,
      nextPhaseRequirements: getNextPhaseRequirements(nextPhase, state.decode.track ?? "standard")
    };
  }
}
