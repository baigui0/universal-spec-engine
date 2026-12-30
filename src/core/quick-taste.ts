import {
  AUTO_PICK_BEST_OPTION,
  LockedQuickTasteSchema,
  QuickTasteDiscoverySchema,
  type DecodeContract,
  type LockedQuickTaste,
  type QuickTasteDiscovery,
  type QuickTastePreferences,
  type QuickTasteQuestion,
  type ResolvedQuickTasteTheme,
  type VisualArchetype
} from "./contracts.js";
import { sanitizeExternalText } from "./sanitize.js";

const AUTO_PICK_RE = /^auto[- ]?pick(?:[- ]?best)?$/i;

function isAutoPickValue(value: string | undefined): boolean {
  if (value === undefined) {
    return true;
  }
  const trimmed = value.trim();
  return trimmed.length === 0 || AUTO_PICK_RE.test(trimmed);
}

function buildAppTypeOptions(decode: DecodeContract): string[] {
  if (decode.domain === "web_app" || decode.domain === "other") {
    return [
      "SaaS / Product Launch (Signups & Demo)",
      "Portfolio / Studio Showcase (Inquiries)",
      "Interactive Web App / Tool (Activation)",
      AUTO_PICK_BEST_OPTION
    ];
  }

  return [
    "Developer CLI / SDK (Fast Adoption)",
    "Automation / Agent Workflow (Task Completion)",
    "Companion Web Dashboard / Docs (Signups)",
    AUTO_PICK_BEST_OPTION
  ];
}

function buildStackStyleOptions(decode: DecodeContract): string[] {
  const candidates = decode.stackCandidates
    .map((c) => sanitizeExternalText(c.name, 48))
    .filter((name) => name.length > 0)
    .slice(0, 3);

  const recommended: string[] = [];
  if (candidates.length > 0) {
    recommended.push(`${candidates.join(" + ")} (Verified Project Stack)`);
  }

  const defaults = [
    "Next.js + Tailwind (Linear / Apple Stage)",
    "Vite + React + Motion (Interactive Lab)",
    "Astro + Editorial Grid (High-Contrast Studio)"
  ];

  for (const option of defaults) {
    if (recommended.length >= 3) {
      break;
    }
    if (!recommended.includes(option)) {
      recommended.push(option);
    }
  }

  recommended.push(AUTO_PICK_BEST_OPTION);
  return recommended;
}

/**
 * Builds the concise 3-Question Quick Taste Discovery prompt (token-saver)
 * before full spec/code generation when user taste preferences are unspecified.
 */
export function buildQuickTasteDiscoveryPrompt(decode: DecodeContract): QuickTasteDiscovery {
  const goalPreview = sanitizeExternalText(decode.goal, 80);

  const questions: QuickTasteQuestion[] = [
    {
      id: "app-type-and-goal",
      number: 1,
      question: "Website/App type & primary conversion goal?",
      recommendedOptions: buildAppTypeOptions(decode),
      defaultOption: AUTO_PICK_BEST_OPTION
    },
    {
      id: "visual-theme",
      number: 2,
      question: "Visual theme preference?",
      recommendedOptions: [
        "Dark Minimal",
        "Clean Light",
        "High-Contrast Brand",
        AUTO_PICK_BEST_OPTION
      ],
      defaultOption: AUTO_PICK_BEST_OPTION
    },
    {
      id: "stack-or-reference-style",
      number: 3,
      question: "Preferred stack or reference style?",
      recommendedOptions: buildStackStyleOptions(decode),
      defaultOption: AUTO_PICK_BEST_OPTION
    }
  ];

  const promptText = [
    `Quick Taste Discovery for "${goalPreview}" (reply with 1 choice like "Auto-Pick Best" or pick 1-3 below to lock before full spec generation):`,
    ...questions.map(
      (q) =>
        `${q.number}. ${q.question} [${q.recommendedOptions.join(" | ")}] (default: ${q.defaultOption})`
    )
  ].join("\n");

  return QuickTasteDiscoverySchema.parse({
    status: "awaiting_taste_or_autopick",
    singleChoiceShortcut:
      'Reply "Auto-Pick Best" (or pass tastePreferences: { autoPickBest: true }) to lock recommended defaults in one turn.',
    promptText,
    questions
  });
}

function inferBestAppTypeAndGoal(decode: DecodeContract): string {
  const goal = decode.goal.toLowerCase();
  if (/\b(?:portfolio|studio|agency|personal\s+brand)\b/.test(goal)) {
    return "Portfolio / Studio Showcase (Inquiries)";
  }
  if (/\b(?:dashboard|tool|calculator|workbench|editor|kanban|crm)\b/.test(goal)) {
    return "Interactive Web App / Tool (Activation)";
  }
  if (decode.domain === "cli_tool" || decode.domain === "library") {
    return "Developer CLI / SDK (Fast Adoption)";
  }
  if (decode.domain === "ai_agent") {
    return "Automation / Agent Workflow (Task Completion)";
  }
  return "SaaS / Product Launch (Signups & Demo)";
}

function inferBestVisualTheme(decode: DecodeContract): ResolvedQuickTasteTheme {
  const goal = decode.goal.toLowerCase();
  if (/\b(?:light|clean\s+light|minimal\s+light|docs|documentation|blog)\b/.test(goal)) {
    return "Clean Light";
  }
  if (/\b(?:editorial|brand|agency|bold|high[- ]contrast|magazine)\b/.test(goal)) {
    return "High-Contrast Brand";
  }
  return "Dark Minimal";
}

function inferBestStackOrReferenceStyle(
  decode: DecodeContract,
  visualTheme: ResolvedQuickTasteTheme,
  appTypeAndGoal: string
): string {
  const candidates = decode.stackCandidates
    .map((c) => sanitizeExternalText(c.name, 48))
    .filter((name) => name.length > 0)
    .slice(0, 3);

  if (candidates.length > 0) {
    return `${candidates.join(" + ")} (${visualTheme})`;
  }
  if (visualTheme === "High-Contrast Brand") {
    return "Astro + Editorial Grid (High-Contrast Studio)";
  }
  if (appTypeAndGoal.includes("Interactive")) {
    return "Vite + React + Motion (Interactive Lab)";
  }
  return "Next.js + Tailwind (Linear / Apple Stage)";
}

function mapTasteToArchetype(
  visualTheme: ResolvedQuickTasteTheme,
  stackOrReferenceStyle: string
): VisualArchetype {
  const lowerStyle = stackOrReferenceStyle.toLowerCase();
  if (visualTheme === "High-Contrast Brand" || /\beditorial\b/.test(lowerStyle)) {
    return "editorial-studio";
  }
  if (/\b(?:lab|interactive|vite|node)\b/.test(lowerStyle)) {
    return "interactive-engineering-lab";
  }
  return "product-stage";
}

/**
 * Resolves explicit or `"Auto-Pick Best"` taste preferences into a deterministic,
 * locked profile and concise confirmation summary before heavy spec generation.
 */
export function resolveQuickTastePreferences(
  preferences: QuickTastePreferences | undefined,
  decode: DecodeContract
): LockedQuickTaste {
  const forceAuto = preferences?.autoPickBest === true;

  const useAutoAppType = forceAuto || isAutoPickValue(preferences?.appTypeAndGoal);
  const appTypeAndGoal = useAutoAppType
    ? inferBestAppTypeAndGoal(decode)
    : sanitizeExternalText(preferences?.appTypeAndGoal ?? "", 200) || inferBestAppTypeAndGoal(decode);

  const rawTheme = preferences?.visualTheme;
  const useAutoTheme = forceAuto || rawTheme === undefined || rawTheme === AUTO_PICK_BEST_OPTION;
  const visualTheme: ResolvedQuickTasteTheme = useAutoTheme
    ? inferBestVisualTheme(decode)
    : rawTheme;

  const useAutoStack = forceAuto || isAutoPickValue(preferences?.stackOrReferenceStyle);
  const stackOrReferenceStyle = useAutoStack
    ? inferBestStackOrReferenceStyle(decode, visualTheme, appTypeAndGoal)
    : sanitizeExternalText(preferences?.stackOrReferenceStyle ?? "", 200) ||
      inferBestStackOrReferenceStyle(decode, visualTheme, appTypeAndGoal);

  const suggestedVisualArchetype = mapTasteToArchetype(visualTheme, stackOrReferenceStyle);
  const usedAutoPick = forceAuto || useAutoAppType || useAutoTheme || useAutoStack;

  const confirmationSummary =
    `Locked Taste Profile: Type/Goal = ${appTypeAndGoal} | Visual Theme = ${visualTheme} | Stack/Style = ${stackOrReferenceStyle} (Archetype: ${suggestedVisualArchetype}). Proceeding with aligned spec generation.`;

  return LockedQuickTasteSchema.parse({
    appTypeAndGoal,
    visualTheme,
    stackOrReferenceStyle,
    suggestedVisualArchetype,
    usedAutoPick,
    confirmationSummary
  });
}
