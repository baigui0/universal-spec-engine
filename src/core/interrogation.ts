import { z } from "zod";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  InterrogateContractSchema,
  SHA256_HEX_REGEX,
  type DecodeDomain,
  type InterrogateContract,
  type ProjectState,
  type ProjectTrack
} from "./contracts.js";
import { RoleIdSchema, type RoleId, type RolePanelResult } from "./roles.js";
import { sanitizeExternalText } from "./sanitize.js";

export const QUESTION_ID_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export const QuestionIdSchema = z
  .string()
  .min(1)
  .max(48)
  .regex(QUESTION_ID_REGEX, "Question ID must be a lowercase kebab-case slug (max 48 chars).");

export const InterrogationQuestionTypeSchema = z.enum(["string", "boolean", "enum"]);
export type InterrogationQuestionType = z.infer<typeof InterrogationQuestionTypeSchema>;

export const InterrogationQuestionSchema = z
  .strictObject({
    id: QuestionIdSchema,
    roleId: RoleIdSchema,
    domainTag: z.string().trim().min(1).max(64),
    title: z.string().trim().min(1).max(120),
    prompt: z.string().trim().min(1).max(300),
    type: InterrogationQuestionTypeSchema,
    required: z.boolean(),
    options: z.array(z.string().trim().min(1).max(120)).min(2).max(8).optional(),
    defaultValue: z.union([z.string().max(300), z.boolean()]).optional()
  })
  .superRefine((question, ctx) => {
    if (question.type === "enum") {
      if (question.options === undefined || question.options.length < 2) {
        ctx.addIssue({
          code: "custom",
          path: ["options"],
          message: "Enum questions must define 2 to 8 options."
        });
      }
      if (
        question.defaultValue !== undefined &&
        (typeof question.defaultValue !== "string" ||
          !(question.options ?? []).includes(question.defaultValue))
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["defaultValue"],
          message: "Enum defaultValue must be one of the declared options."
        });
      }
    } else if (question.options !== undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["options"],
        message: "Only enum questions may define options."
      });
    }

    if (
      question.type === "boolean" &&
      question.defaultValue !== undefined &&
      typeof question.defaultValue !== "boolean"
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["defaultValue"],
        message: "Boolean defaultValue must be a boolean."
      });
    }

    if (
      question.type === "string" &&
      question.defaultValue !== undefined &&
      typeof question.defaultValue !== "string"
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["defaultValue"],
        message: "String defaultValue must be a string."
      });
    }
  });

export type InterrogationQuestion = z.infer<typeof InterrogationQuestionSchema>;

export const InterrogationRoundSchema = z.strictObject({
  roundNumber: z.number().int().min(1).max(3),
  theme: z.string().trim().min(1).max(160),
  questions: z.array(InterrogationQuestionSchema).min(3).max(5),
  roundHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "roundHash must be a 64-character lowercase hex SHA-256.")
});
export type InterrogationRound = z.infer<typeof InterrogationRoundSchema>;

export const InterrogationAnswerMapSchema = z.record(
  QuestionIdSchema,
  z.union([z.string().max(1000), z.boolean()])
);
export type InterrogationAnswerMap = z.infer<typeof InterrogationAnswerMapSchema>;

export type InterrogationErrorCode =
  | "INVALID_ROUND"
  | "INVALID_ANSWERS"
  | "MISSING_REQUIRED_ANSWER"
  | "UNKNOWN_ANSWER_KEY"
  | "PROTOTYPE_KEY_REJECTED"
  | "INVALID_ENUM_OPTION";

export class InterrogationError extends Error {
  public readonly code: InterrogationErrorCode;

  public constructor(code: InterrogationErrorCode, message: string) {
    super(message);
    this.name = "InterrogationError";
    this.code = code;
  }
}

export type ElicitationPropertySchema =
  | {
      readonly type: "string";
      readonly title: string;
      readonly description: string;
      readonly minLength?: number;
      readonly maxLength: number;
      readonly default?: string;
    }
  | {
      readonly type: "boolean";
      readonly title: string;
      readonly description: string;
      readonly default?: boolean;
    }
  | {
      readonly type: "string";
      readonly title: string;
      readonly description: string;
      readonly enum: string[];
      readonly default?: string;
    };

export type ElicitationFormSchema = {
  readonly type: "object";
  readonly properties: Record<string, ElicitationPropertySchema>;
  readonly required: string[];
};

export interface MergedInterrogationResult {
  readonly sanitizedAnswers: Record<string, string | boolean>;
  readonly updatedContract: InterrogateContract;
  readonly completedRounds: number;
  readonly readyForBlueprint: boolean;
}

const FORBIDDEN_PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_ANSWER_TEXT_LENGTH = 600;

const ROUND_THEMES: Record<1 | 2 | 3, string> = {
  1: "Core Scope, Architecture & Target Constraints",
  2: "Failure Modes, Security Boundaries & Data/Compat Contracts",
  3: "Operational Budgets, Testing & Delivery Acceptance"
};

function pickPanelRole(panel: RolePanelResult, preferred: readonly RoleId[]): RoleId {
  const panelIds = new Set(panel.roles.map((role) => role.id));
  for (const candidate of preferred) {
    if (panelIds.has(candidate)) {
      return candidate;
    }
  }
  return panel.roles[0]?.id ?? "adversarial-qa-lead";
}

function formatPlatformSummary(state: ProjectState): string {
  const platforms = state.decode.targetPlatforms
    .map((p) => sanitizeExternalText(p, 32))
    .filter((p) => p.length > 0)
    .slice(0, 4);
  return platforms.length > 0 ? platforms.join(", ") : "target runtime";
}

function formatResearchContext(state: ProjectState): string {
  if (state.research === undefined) {
    return "pending research";
  }
  const adapters = state.research.adaptersRun
    .map((a) => sanitizeExternalText(a, 24))
    .filter((a) => a.length > 0)
    .slice(0, 3);
  const resolvedCount = state.research.blockingIssues.filter((issue) => issue.resolved).length;
  const adapterLabel = adapters.length > 0 ? adapters.join(", ") : "verified registries";
  if (resolvedCount > 0) {
    return `${adapterLabel} (${resolvedCount} resolved blocker${resolvedCount === 1 ? "" : "s"})`;
  }
  return adapterLabel;
}

function clampPrompt(text: string): string {
  return sanitizeExternalText(text, 300);
}

function clampTitle(text: string): string {
  return sanitizeExternalText(text, 120);
}

function getDomainRound1Question(
  domain: DecodeDomain,
  panel: RolePanelResult,
  platformSummary: string
): InterrogationQuestion {
  switch (domain) {
    case "web_app":
      return {
        id: "web-rendering-model",
        roleId: pickPanelRole(panel, ["web-systems-architect"]),
        domainTag: "architecture",
        title: clampTitle("Rendering & Session Boundary"),
        prompt: clampPrompt(
          `For ${platformSummary}, specify the SSR vs CSR split and session boundary model.`
        ),
        type: "enum",
        required: true,
        options: ["ssr-with-http-cookies", "spa-with-bff-proxy", "static-edge-api"],
        defaultValue: "ssr-with-http-cookies"
      };
    case "mobile_app":
      return {
        id: "mobile-offline-sync",
        roleId: pickPanelRole(panel, ["mobile-systems-architect"]),
        domainTag: "offline-sync",
        title: clampTitle("Offline Sync & Conflict Strategy"),
        prompt: clampPrompt(
          `For ${platformSummary}, define the offline-first storage and sync conflict resolution strategy.`
        ),
        type: "enum",
        required: true,
        options: ["local-first-crdt", "optimistic-queue-lww", "online-only-cached"],
        defaultValue: "optimistic-queue-lww"
      };
    case "game_mod":
      return {
        id: "mod-loader-sidedness",
        roleId: pickPanelRole(panel, ["game-mod-engineer"]),
        domainTag: "sidedness",
        title: clampTitle("Mod Loader & Sidedness Split"),
        prompt: clampPrompt(
          `For ${platformSummary}, specify the target mod loader(s) and client/server execution split.`
        ),
        type: "enum",
        required: true,
        options: ["dual-sided-network-sync", "server-only-plugin", "client-only-ui"],
        defaultValue: "dual-sided-network-sync"
      };
    case "game":
      return {
        id: "sim-tick-determinism",
        roleId: pickPanelRole(panel, ["game-systems-architect"]),
        domainTag: "simulation",
        title: clampTitle("Fixed Timestep & Frame Budget"),
        prompt: clampPrompt(
          `For ${platformSummary}, specify the fixed simulation tick rate (Hz) and target frame-time budget (ms).`
        ),
        type: "string",
        required: true
      };
    case "desktop_app":
      return {
        id: "desktop-ipc-boundary",
        roleId: pickPanelRole(panel, ["desktop-native-engineer"]),
        domainTag: "ipc-boundary",
        title: clampTitle("OS Matrix & IPC Boundary"),
        prompt: clampPrompt(
          `For ${platformSummary}, describe the renderer-to-native IPC allowlist and packaging target.`
        ),
        type: "string",
        required: true
      };
    case "cli_tool":
      return {
        id: "cli-output-contract",
        roleId: pickPanelRole(panel, ["cli-dx-engineer"]),
        domainTag: "cli-contract",
        title: clampTitle("Machine Output & Stdio Contract"),
        prompt: clampPrompt(
          `For ${platformSummary}, choose the primary stdout machine-readable output contract.`
        ),
        type: "enum",
        required: true,
        options: ["json-stdout-stderr-logs", "ndjson-streaming", "human-text-with-json-flag"],
        defaultValue: "json-stdout-stderr-logs"
      };
    case "ai_agent":
      return {
        id: "agent-trust-boundary",
        roleId: pickPanelRole(panel, ["ai-agent-security-architect"]),
        domainTag: "trust-boundary",
        title: clampTitle("Tool Permission & Trust Boundary"),
        prompt: clampPrompt(
          `For ${platformSummary}, select the human-in-the-loop gate policy for side-effecting tools.`
        ),
        type: "enum",
        required: true,
        options: ["explicit-approval-required", "scoped-allowlist-only", "read-only-sandbox"],
        defaultValue: "explicit-approval-required"
      };
    case "library":
      return {
        id: "library-module-contract",
        roleId: pickPanelRole(panel, ["library-contract-architect"]),
        domainTag: "api-contract",
        title: clampTitle("Module Format & Public API Scope"),
        prompt: clampPrompt(
          `For ${platformSummary}, select the module distribution format and semver stability policy.`
        ),
        type: "enum",
        required: true,
        options: ["esm-only-strict-ts", "dual-esm-cjs", "browser-edge-esm"],
        defaultValue: "esm-only-strict-ts"
      };
    case "other":
      return {
        id: "core-system-boundary",
        roleId: pickPanelRole(panel, ["web-systems-architect", "library-contract-architect"]),
        domainTag: "architecture",
        title: clampTitle("Primary System Boundary"),
        prompt: clampPrompt(
          `For ${platformSummary}, define the core module boundaries and primary runtime interface.`
        ),
        type: "string",
        required: true
      };
  }
}

function buildRound1Questions(
  state: ProjectState,
  panel: RolePanelResult,
  platformSummary: string,
  researchSummary: string
): InterrogationQuestion[] {
  const domainQuestion = getDomainRound1Question(state.decode.domain, panel, platformSummary);
  const goalPreview = sanitizeExternalText(state.decode.goal, 80);

  return [
    domainQuestion,
    {
      id: "primary-scope-non-goals",
      roleId: pickPanelRole(panel, ["library-contract-architect", "web-systems-architect"]),
      domainTag: "scope",
      title: clampTitle("In-Scope Deliverables & Non-Goals"),
      prompt: clampPrompt(
        `For "${goalPreview}", list the must-have v1 deliverables and explicit out-of-scope exclusions.`
      ),
      type: "string",
      required: true
    },
    {
      id: "stack-version-pinning",
      roleId: pickPanelRole(panel, ["supply-chain-appsec-auditor"]),
      domainTag: "dependencies",
      title: clampTitle("Verified Stack & Version Pinning"),
      prompt: clampPrompt(
        `Research via ${researchSummary} is recorded. Confirm strict lockfile/exact version pinning for dependencies?`
      ),
      type: "boolean",
      required: true,
      defaultValue: true
    },
    {
      id: "target-deployment-mode",
      roleId: pickPanelRole(panel, ["desktop-native-engineer", "cli-dx-engineer"]),
      domainTag: "deployment",
      title: clampTitle("Target Execution & Packaging Mode"),
      prompt: clampPrompt(
        `Specify how users will install or run this ${state.decode.domain} on ${platformSummary}.`
      ),
      type: "string",
      required: false
    }
  ];
}

function buildRound2Questions(
  state: ProjectState,
  panel: RolePanelResult,
  platformSummary: string,
  researchSummary: string
): InterrogationQuestion[] {
  const isModOrGame = state.decode.domain === "game_mod" || state.decode.domain === "game";
  return [
    {
      id: "untrusted-input-sanitization",
      roleId: pickPanelRole(panel, ["supply-chain-appsec-auditor", "ai-agent-security-architect"]),
      domainTag: "security-boundary",
      title: clampTitle("Untrusted Input & Validation Boundary"),
      prompt: clampPrompt(
        `Define schema validation and sanitization rules for all external inputs entering ${state.decode.domain}.`
      ),
      type: "string",
      required: true
    },
    {
      id: "failure-mode-degradation",
      roleId: pickPanelRole(panel, ["web-systems-architect", "desktop-native-engineer"]),
      domainTag: "resilience",
      title: clampTitle("Fail-Closed Error & Recovery Policy"),
      prompt: clampPrompt(
        `Select the failure-mode behavior when external dependencies or storage checks fail on ${platformSummary}.`
      ),
      type: "enum",
      required: true,
      options: ["fail-closed-structured-error", "retry-with-bounded-backoff", "read-only-degraded"],
      defaultValue: "fail-closed-structured-error"
    },
    {
      id: isModOrGame ? "save-packet-compat" : "data-schema-compat",
      roleId: pickPanelRole(panel, ["game-mod-engineer", "library-contract-architect"]),
      domainTag: "compatibility",
      title: clampTitle(
        isModOrGame ? "Save & Packet Compatibility Contract" : "Data & Schema Compatibility Contract"
      ),
      prompt: clampPrompt(
        `State backward-compatibility and migration expectations for persisted state (${researchSummary}).`
      ),
      type: "string",
      required: true
    },
    {
      id: "egress-allowlist-strict",
      roleId: pickPanelRole(panel, ["supply-chain-appsec-auditor"]),
      domainTag: "network-egress",
      title: clampTitle("Strict Network Egress Allowlist"),
      prompt: clampPrompt(
        "Should all outbound network calls be restricted to an explicit HTTPS allowlist with response size caps?"
      ),
      type: "boolean",
      required: true,
      defaultValue: true
    }
  ];
}

function buildRound3Questions(
  state: ProjectState,
  panel: RolePanelResult,
  platformSummary: string
): InterrogationQuestion[] {
  return [
    {
      id: "performance-latency-budget",
      roleId: pickPanelRole(panel, ["game-systems-architect", "web-systems-architect", "cli-dx-engineer"]),
      domainTag: "performance",
      title: clampTitle("Latency, Memory & Resource Budgets"),
      prompt: clampPrompt(
        `Define the hard latency, memory, or startup ceiling for ${state.decode.domain} on ${platformSummary}.`
      ),
      type: "string",
      required: true
    },
    {
      id: "offline-deterministic-tests",
      roleId: pickPanelRole(panel, ["adversarial-qa-lead"]),
      domainTag: "verification",
      title: clampTitle("Offline Deterministic Verification Gate"),
      prompt: clampPrompt(
        "Require 100% offline deterministic unit/negative-path tests before any release or build sign-off?"
      ),
      type: "boolean",
      required: true,
      defaultValue: true
    },
    {
      id: "acceptance-signoff-criteria",
      roleId: pickPanelRole(panel, ["adversarial-qa-lead", "library-contract-architect"]),
      domainTag: "acceptance",
      title: clampTitle("Delivery Acceptance Criteria"),
      prompt: clampPrompt(
        "Specify the final automated checks (typecheck, build, static audit, integration tests) required for sign-off."
      ),
      type: "string",
      required: true
    },
    {
      id: "ci-non-interactive-mode",
      roleId: pickPanelRole(panel, ["cli-dx-engineer", "adversarial-qa-lead"]),
      domainTag: "ci-readiness",
      title: clampTitle("Non-Interactive CI Execution Mode"),
      prompt: clampPrompt(
        "Select how workflows and verification scripts behave in non-TTY CI environments."
      ),
      type: "enum",
      required: false,
      options: ["fail-fast-no-prompts", "env-flag-overrides", "headless-json-report"],
      defaultValue: "fail-fast-no-prompts"
    }
  ];
}

/**
 * Deterministically generates 3 to 5 domain- and stack-specific interrogation questions
 * for the requested round (1..3) with an RFC 8785 SHA-256 roundHash.
 * Never generates questions requesting passwords, API keys, secrets, tokens, or payment credentials.
 */
export function generateInterrogationRound(
  state: ProjectState,
  panel: RolePanelResult,
  roundNumber?: number
): InterrogationRound {
  const inferredRound = Math.min(3, (state.interrogate?.rounds.length ?? 0) + 1);
  const targetRound = roundNumber ?? inferredRound;

  if (targetRound !== 1 && targetRound !== 2 && targetRound !== 3) {
    throw new InterrogationError(
      "INVALID_ROUND",
      `Interrogation roundNumber must be 1, 2, or 3; received ${String(roundNumber)}.`
    );
  }

  if (targetRound > 1) {
    const completedRounds = new Set((state.interrogate?.rounds ?? []).map((entry) => entry.round));
    if (!completedRounds.has(targetRound - 1)) {
      throw new InterrogationError(
        "INVALID_ROUND",
        `Cannot generate interrogation round ${targetRound} before round ${targetRound - 1} is completed.`
      );
    }
  }

  const platformSummary = formatPlatformSummary(state);
  const researchSummary = formatResearchContext(state);
  const theme = ROUND_THEMES[targetRound];

  let questions: InterrogationQuestion[];
  switch (targetRound) {
    case 1:
      questions = buildRound1Questions(state, panel, platformSummary, researchSummary);
      break;
    case 2:
      questions = buildRound2Questions(state, panel, platformSummary, researchSummary);
      break;
    case 3:
      questions = buildRound3Questions(state, panel, platformSummary);
      break;
  }

  const roundHash = sha256CanonicalJson({
    roundNumber: targetRound,
    theme,
    questions
  });

  return InterrogationRoundSchema.parse({
    roundNumber: targetRound,
    theme,
    questions,
    roundHash
  });
}

/**
 * Converts an InterrogationRound into a strictly flat MCP Form Mode JSON Schema
 * with explicit maxLength on all string properties and zero nested objects.
 */
export function buildElicitationFormSchema(round: InterrogationRound): ElicitationFormSchema {
  const properties: Record<string, ElicitationPropertySchema> = {};
  const required: string[] = [];

  for (const question of round.questions) {
    if (question.required) {
      required.push(question.id);
    }

    if (question.type === "boolean") {
      properties[question.id] = {
        type: "boolean",
        title: question.title,
        description: question.prompt,
        ...(typeof question.defaultValue === "boolean" ? { default: question.defaultValue } : {})
      };
    } else if (question.type === "enum") {
      const options = [...(question.options ?? [])];
      properties[question.id] = {
        type: "string",
        title: question.title,
        description: question.prompt,
        enum: options,
        ...(typeof question.defaultValue === "string" ? { default: question.defaultValue } : {})
      };
    } else {
      properties[question.id] = {
        type: "string",
        title: question.title,
        description: question.prompt,
        minLength: question.required ? 1 : 0,
        maxLength: MAX_ANSWER_TEXT_LENGTH,
        ...(typeof question.defaultValue === "string" ? { default: question.defaultValue } : {})
      };
    }
  }

  return {
    type: "object",
    properties,
    required
  };
}

/**
 * Validates, sanitizes (F-01), and merges untrusted round answers into an InterrogateContract.
 * Rejects prototype-pollution keys, unknown answer keys, missing required answers, and invalid enum values.
 */
export function validateAndMergeInterrogationAnswers(
  existing: InterrogateContract | undefined,
  round: InterrogationRound,
  rawAnswers: Record<string, unknown>,
  track: ProjectTrack = "standard"
): MergedInterrogationResult {
  if (typeof rawAnswers !== "object" || rawAnswers === null || Array.isArray(rawAnswers)) {
    throw new InterrogationError("INVALID_ANSWERS", "Answers payload must be a flat JSON object.");
  }

  const ownKeys = Object.getOwnPropertyNames(rawAnswers);
  for (const key of ownKeys) {
    if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) {
      throw new InterrogationError(
        "PROTOTYPE_KEY_REJECTED",
        `Rejected forbidden prototype key "${key}" in interrogation answers.`
      );
    }
  }

  const questionMap = new Map<string, InterrogationQuestion>(
    round.questions.map((question) => [question.id, question])
  );

  for (const key of ownKeys) {
    if (!questionMap.has(key)) {
      throw new InterrogationError(
        "UNKNOWN_ANSWER_KEY",
        `Unknown answer key "${key}" is not part of round ${round.roundNumber}.`
      );
    }
  }

  const sanitizedAnswers: Record<string, string | boolean> = {};
  const formattedRoundAnswers: string[] = [];

  for (const question of round.questions) {
    const hasAnswer = Object.prototype.hasOwnProperty.call(rawAnswers, question.id);
    const rawValue = hasAnswer ? rawAnswers[question.id] : undefined;

    if (rawValue === undefined) {
      if (question.required) {
        throw new InterrogationError(
          "MISSING_REQUIRED_ANSWER",
          `Missing required answer for "${question.id}".`
        );
      }
      continue;
    }

    if (question.type === "boolean") {
      if (typeof rawValue !== "boolean") {
        throw new InterrogationError(
          "INVALID_ANSWERS",
          `Answer for "${question.id}" must be a boolean.`
        );
      }
      sanitizedAnswers[question.id] = rawValue;
      formattedRoundAnswers.push(`${question.id}=${rawValue ? "true" : "false"}`);
      continue;
    }

    if (typeof rawValue !== "string") {
      throw new InterrogationError(
        "INVALID_ANSWERS",
        `Answer for "${question.id}" must be a string.`
      );
    }

    if (question.type === "enum") {
      const cleanedOption = sanitizeExternalText(rawValue, 120);
      if (!(question.options ?? []).includes(cleanedOption)) {
        throw new InterrogationError(
          "INVALID_ENUM_OPTION",
          `Answer for "${question.id}" must be one of: ${(question.options ?? []).join(", ")}.`
        );
      }
      sanitizedAnswers[question.id] = cleanedOption;
      formattedRoundAnswers.push(`${question.id}=${cleanedOption}`);
      continue;
    }

    const cleanedText = sanitizeExternalText(rawValue, MAX_ANSWER_TEXT_LENGTH);
    if (question.required && cleanedText.length === 0) {
      throw new InterrogationError(
        "MISSING_REQUIRED_ANSWER",
        `Required answer for "${question.id}" cannot be empty.`
      );
    }
    if (cleanedText.length > 0) {
      sanitizedAnswers[question.id] = cleanedText;
      formattedRoundAnswers.push(`${question.id}=${cleanedText}`);
    }
  }

  if (formattedRoundAnswers.length === 0) {
    throw new InterrogationError(
      "MISSING_REQUIRED_ANSWER",
      `At least one answered question is required for round ${round.roundNumber}.`
    );
  }

  const roundPrefix = `[round-${round.roundNumber}:`;
  const preservedRounds = (existing?.rounds ?? []).filter(
    (entry) => entry.round !== round.roundNumber
  );
  const newRoundEntry = {
    round: round.roundNumber,
    questions: round.questions.map((q) => `${q.id}: ${q.title} — ${q.prompt}`),
    answers: formattedRoundAnswers
  };

  const mergedRounds = [...preservedRounds, newRoundEntry].sort((a, b) => a.round - b.round);

  const preservedRequirements = (existing?.lockedRequirements ?? []).filter(
    (req) => !req.startsWith(roundPrefix)
  );
  const newRequirements = Object.entries(sanitizedAnswers).map(
    ([qId, val]) => `${roundPrefix}${qId}] ${String(val)}`
  );
  const lockedRequirements = [...preservedRequirements, ...newRequirements];

  const updatedContract = InterrogateContractSchema.parse({
    rounds: mergedRounds,
    lockedRequirements,
    userConfirmed: true
  });

  const completedRoundNumbers = new Set(updatedContract.rounds.map((r) => r.round));
  const readyForBlueprint =
    track === "quick"
      ? completedRoundNumbers.has(1)
      : completedRoundNumbers.has(1) &&
        completedRoundNumbers.has(2) &&
        completedRoundNumbers.has(3);

  return {
    sanitizedAnswers,
    updatedContract,
    completedRounds: updatedContract.rounds.length,
    readyForBlueprint
  };
}
