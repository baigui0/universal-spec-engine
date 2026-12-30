import type {
  BlueprintContract,
  CraftTier,
  MotionChoreographyEntry,
  ProjectState,
  StackCandidate,
  UniversalCategory,
  VisualArchetype,
  VisualAssetPlanEntry
} from "./contracts.js";

export interface ArchetypeProfile {
  readonly id: VisualArchetype;
  readonly label: string;
  readonly summary: string;
  readonly visualSystem: string;
  readonly defaultMotionChoreography: readonly MotionChoreographyEntry[];
  readonly defaultVisualAssetPlan: readonly VisualAssetPlanEntry[];
}

const WEB_UI_FRAMEWORKS = new Set([
  "react",
  "react-dom",
  "next",
  "nextjs",
  "vite",
  "vue",
  "svelte",
  "astro",
  "nuxt",
  "solid-js",
  "@angular/core",
  "tailwindcss",
  "gsap",
  "lenis",
  "framer-motion",
  "motion",
  "lottie-web",
  "web-ui"
]);

const NON_WEB_UI_CATEGORIES = new Set<UniversalCategory>([
  "game_engines_mods_ugc",
  "creative_dcc_plugins",
  "browser_ide_extensions",
  "bots_automation",
  "hardware_embedded_iot"
]);

const TRIVIAL_NON_CONTENT_RE =
  /^(?:none|n\/a|na|tbd|todo|skip|placeholder|use placeholder|best defaults?|defaults?|minimal|later|same|-+|\.+)$/i;

const CONTACT_DESTINATION_RE =
  /(?:[^\s@]+@[^\s@]+\.[^\s@]+|https?:\/\/\S+|mailto:\S+|(?:^|\s)@[a-z0-9_.-]{2,}|\b[a-z0-9-]+\.(?:com|dev|io|org|net|app|co|ai|me)\b|\b(?:email|contact|reach|mailto|github|linkedin|portfolio|twitter|x\.com)\s*[:=])/i;

const BEST_DEFAULTS_PHRASE_RE =
  /\b(?:best[ -]?defaults?|use[ -]?defaults?|recommended[ -]?defaults?|high[ -]?craft[ -]?strict[ -]?security|minimal[ -]?input)\b/i;

export const BANNED_WEB_CLICHE_PATTERNS: readonly {
  readonly label: string;
  readonly regex: RegExp;
}[] = [
  {
    label: "2D floating-dot particle loops",
    regex: /\b(?:floating[- ]dot|particle[- ]loop|tsparticles|particles\.js|drifting[- ]dots)\b/i
  },
  {
    label: "shallow single-scroll stub",
    regex: /\b(?:shallow single[- ]scroll|single[- ]scroll stub|bare[- ]minimum starter|one[- ]page stub)\b/i
  }
];

export const MANDATORY_OWASP_SECURITY_ITEMS: readonly {
  readonly category: string;
  readonly control: string;
}[] = [
  {
    category: "HTTP Security Headers",
    control:
      "Enforce Content-Security-Policy, X-Content-Type-Options: nosniff, and Referrer-Policy: strict-origin-when-cross-origin on every web response."
  },
  {
    category: "Server-Side Schema Validation",
    control:
      "Validate every form submission, query parameter, and API payload server-side with strict schemas (zod or equivalent) before processing."
  },
  {
    category: "Public Endpoint Abuse Protection",
    control:
      "Enforce bounded rate-limiting and honeypot or challenge verification on all public form and API endpoints; fail closed on abuse."
  },
  {
    category: "External Link Isolation",
    control:
      'Enforce rel="noopener noreferrer" on all external links and validate outbound URLs against explicit https: rules.'
  },
  {
    category: "DOM & HTML Sanitization",
    control:
      "Prohibit dangerouslySetInnerHTML or raw innerHTML injection without strict allowlist HTML sanitization paired with CSP."
  },
  {
    category: "Client Bundle Secret Hygiene",
    control:
      "Prohibit placing credentials, private keys, or internal tokens in NEXT_PUBLIC_* or any client-bundled environment variables."
  }
];

export const ARCHETYPE_PROFILES: Readonly<Record<VisualArchetype, ArchetypeProfile>> = {
  "product-stage": {
    id: "product-stage",
    label: "Product Stage",
    summary: "Apple/Linear dark glass + pinned scroll",
    visualSystem:
      "Obsidian dark glass surfaces, hairline luminous borders, pinned multi-chapter product stage, and crisp typographic hierarchy.",
    defaultMotionChoreography: [
      {
        section: "Hero Product Stage",
        trigger: "mount",
        mechanism: "gsap",
        interactiveState:
          "Staggered headline reveal and depth-layered product stage; respects prefers-reduced-motion."
      },
      {
        section: "Global Scroll Spine",
        trigger: "scroll-scrub",
        mechanism: "lenis",
        interactiveState:
          "Smooth inertial scroll progression synchronized with section chapter indicators."
      },
      {
        section: "Pinned Feature Sequence",
        trigger: "scroll-scrub",
        mechanism: "canvas-sequence",
        interactiveState:
          "Scroll-scrubbed WebP frame sequence paired with accessible chapter jump tabs."
      },
      {
        section: "Deep Case-Study Cards",
        trigger: "viewport-enter",
        mechanism: "motion",
        interactiveState:
          "Physics-damped card reveal with keyboard-navigable detail drawer triggers."
      },
      {
        section: "Interactive Glass Controls",
        trigger: "pointer-spring",
        mechanism: "motion",
        interactiveState:
          "Bounded specular highlight and spring tilt response on pointer hover or focus."
      },
      {
        section: "Telemetry & Flow Diagram",
        trigger: "viewport-enter",
        mechanism: "lottie-web",
        interactiveState:
          "Crisp vector state transition loop with explicit pause/play accessibility control."
      }
    ],
    defaultVisualAssetPlan: [
      {
        path: "public/svg/brand-mark.svg",
        kind: "svg",
        purpose: "Scalable geometric brand emblem and hairline stage dividers."
      },
      {
        path: "public/svg/architecture-grid.svg",
        kind: "svg",
        purpose: "Precision dark-glass schematic overlay for product architecture sections."
      },
      {
        path: "public/lottie/stage-telemetry.json",
        kind: "lottie-json",
        purpose: "Deterministic vector workflow micro-animation for hero capability callouts."
      },
      {
        path: "public/frames/product-stage-001.webp",
        kind: "webp-frames",
        purpose: "High-resolution WebP scroll-scrub frame sequence for pinned product stage."
      }
    ]
  },
  "editorial-studio": {
    id: "editorial-studio",
    label: "Editorial Studio",
    summary: "High-contrast asymmetric storytelling",
    visualSystem:
      "High-contrast editorial grid, bold display-to-body scale contrast, asymmetric split spreads, and tactile chapter transitions.",
    defaultMotionChoreography: [
      {
        section: "Editorial Masthead & Lead",
        trigger: "mount",
        mechanism: "gsap",
        interactiveState:
          "Masked typographic line reveal and hairline rule draw on initial paint."
      },
      {
        section: "Long-Form Reading Rhythm",
        trigger: "scroll-scrub",
        mechanism: "lenis",
        interactiveState:
          "Calibrated smooth scroll synced with reading progress and chapter rail."
      },
      {
        section: "Asymmetric Story Plates",
        trigger: "scroll-scrub",
        mechanism: "canvas-sequence",
        interactiveState:
          "Pinned parallax plate sequence stepping through visual craft proof points."
      },
      {
        section: "Case-Study Narrative Blocks",
        trigger: "viewport-enter",
        mechanism: "motion",
        interactiveState:
          "Directional reveal on viewport entry with instant expand/collapse project briefs."
      },
      {
        section: "Index & Archive Hover Previews",
        trigger: "pointer-spring",
        mechanism: "motion",
        interactiveState:
          "Spring-eased floating preview card anchored cleanly without layout shift."
      },
      {
        section: "Studio Signature Stamp",
        trigger: "viewport-enter",
        mechanism: "lottie-web",
        interactiveState:
          "Vector ink-stroke emblem animation triggered once on footer reveal."
      }
    ],
    defaultVisualAssetPlan: [
      {
        path: "public/svg/editorial-monogram.svg",
        kind: "svg",
        purpose: "Custom vector masthead monogram and asymmetric editorial rules."
      },
      {
        path: "public/svg/case-study-annotations.svg",
        kind: "svg",
        purpose: "Vector callout markers and bespoke typography ornaments."
      },
      {
        path: "public/lottie/editorial-seal.json",
        kind: "lottie-json",
        purpose: "Vector studio seal micro-animation for colophon and inquiry sections."
      },
      {
        path: "public/frames/editorial-plate-001.webp",
        kind: "webp-frames",
        purpose: "Pre-rendered WebP visual plates for asymmetric pinned story chapters."
      }
    ]
  },
  "interactive-engineering-lab": {
    id: "interactive-engineering-lab",
    label: "Interactive Engineering Lab",
    summary: "Live node/system explorer",
    visualSystem:
      "Precision technical grid, live inspectable system graph, tabular-nums telemetry readouts, and interactive sandbox controls.",
    defaultMotionChoreography: [
      {
        section: "Lab Boot & Control Header",
        trigger: "mount",
        mechanism: "gsap",
        interactiveState:
          "Sequential telemetry readout initialization and interactive mode switcher."
      },
      {
        section: "System Topology Scroll Track",
        trigger: "scroll-scrub",
        mechanism: "lenis",
        interactiveState:
          "Stepped scroll coupling across live architecture inspection chapters."
      },
      {
        section: "Pipeline Execution Scrub",
        trigger: "scroll-scrub",
        mechanism: "canvas-sequence",
        interactiveState:
          "Deterministic frame sequence showing pipeline state transitions on scroll."
      },
      {
        section: "Node Inspector & Benchmarks",
        trigger: "viewport-enter",
        mechanism: "motion",
        interactiveState:
          "Animated node selection state with live parameter inspection and keyboard tabbing."
      },
      {
        section: "Live Node Graph Handles",
        trigger: "pointer-spring",
        mechanism: "motion",
        interactiveState:
          "Pointer-tracked spring node highlight and interactive edge inspection tooltip."
      },
      {
        section: "Signal & Packet Flow Loop",
        trigger: "viewport-enter",
        mechanism: "lottie-web",
        interactiveState:
          "Vector signal-routing diagram animated on enter with freeze-frame toggle."
      }
    ],
    defaultVisualAssetPlan: [
      {
        path: "public/svg/system-topology.svg",
        kind: "svg",
        purpose: "Interactive vector node/edge architecture schematic with labeled ports."
      },
      {
        path: "public/svg/lab-reticle.svg",
        kind: "svg",
        purpose: "Precision calibration grid and coordinate markers for lab viewports."
      },
      {
        path: "public/lottie/signal-pulse.json",
        kind: "lottie-json",
        purpose: "Vector packet-flow indicator inside the live system explorer."
      },
      {
        path: "public/frames/lab-simulation-001.webp",
        kind: "webp-frames",
        purpose: "WebP hardware/system state sequence for scroll-linked inspection."
      }
    ]
  }
};

/**
 * Determines whether a project targets a web UI or interactive showcase experience.
 */
export function isWebUiProject(
  project: Pick<ProjectState, "decode">,
  extra?: {
    readonly categories?: readonly UniversalCategory[] | undefined;
    readonly stackCandidates?: readonly StackCandidate[] | undefined;
    readonly hostEnvironment?: string | undefined;
  }
): boolean {
  if (project.decode.domain === "web_app") {
    return true;
  }

  if (project.decode.domain !== "other") {
    return false;
  }

  if (extra?.categories?.some((cat) => NON_WEB_UI_CATEGORIES.has(cat)) === true) {
    return false;
  }

  const tokens = [
    ...project.decode.targetPlatforms.map((p) => p.trim().toLowerCase()),
    ...project.decode.stackCandidates.map((c) => c.name.trim().toLowerCase()),
    ...(extra?.stackCandidates ?? []).map((c) => c.name.trim().toLowerCase()),
    ...(extra?.hostEnvironment !== undefined ? [extra.hostEnvironment.trim().toLowerCase()] : [])
  ];

  return tokens.some((token) => WEB_UI_FRAMEWORKS.has(token));
}

const HIGH_CRAFT_INTENT_RE =
  /\b(?:portfolio|personal\s+brand|agency|landing\s+page|product\s+showcase|showcase|product\s+stage|editorial\s+studio|engineering\s+lab|animated|animation|memorable|visual\s+experience|storytelling|immersive|award[- ]?winning|high[- ]craft|3d|webgl|motion\s+choreography)\b/i;

const FUNCTIONAL_INTENT_RE =
  /\b(?:dashboard|saas|admin\s+panel|admin\b|booking|e-?commerce|commerce|crm|erp|inventory|pos|invoice|analytics|portal|workspace|ticketing|kanban|crud|utility\s+app)\b/i;

const MINIMAL_INTENT_RE =
  /\b(?:simple|minimal|minimalist|barebones|bare[- ]bones|plain|basic\s+site|prototype|boilerplate[- ]?free|no[- ]animations?)\b/i;

export interface ConstitutionPolicy {
  readonly isWebUi: boolean;
  readonly craftTier: CraftTier;
  readonly craftAudit: boolean;
  readonly securityHeadersAudit: boolean;
}

/**
 * Classifies a web-ui project's craft tier ('high-craft' | 'functional' | 'minimal')
 * from user intent + track to prevent false blocks on utility or minimal apps.
 */
export function classifyCraftTier(
  project: Pick<ProjectState, "decode" | "interrogate">,
  extra?: {
    readonly blueprint?: BlueprintContract | undefined;
    readonly diskConstitution?: string | null | undefined;
  }
): CraftTier {
  if (extra?.blueprint?.craftTier !== undefined) {
    return extra.blueprint.craftTier;
  }

  if (extra?.diskConstitution !== undefined && extra.diskConstitution !== null) {
    const parsed = parseConstitutionPolicy(extra.diskConstitution);
    if (/\|\s*Craft Tier\s*\|/i.test(extra.diskConstitution)) {
      return parsed.craftTier;
    }
  }

  const goal = project.decode.goal;
  if (MINIMAL_INTENT_RE.test(goal)) {
    return "minimal";
  }
  if (HIGH_CRAFT_INTENT_RE.test(goal)) {
    return "high-craft";
  }
  if (FUNCTIONAL_INTENT_RE.test(goal)) {
    return "functional";
  }

  if (
    project.decode.track === "quick" &&
    project.interrogate?.highCraftSecurityDefaultsLocked !== true &&
    project.interrogate?.visualArchetype === undefined
  ) {
    return "minimal";
  }

  if (
    project.interrogate?.highCraftSecurityDefaultsLocked === true ||
    project.interrogate?.visualArchetype !== undefined
  ) {
    return "high-craft";
  }

  return project.decode.track === "standard" || project.decode.track === "enterprise"
    ? "high-craft"
    : "minimal";
}

/**
 * Parses a CONSTITUTION.md document to determine whether High-Craft web-ui
 * and/or OWASP security header audits are locked for runtime verification.
 */
export function parseConstitutionPolicy(markdown: string): ConstitutionPolicy {
  const tierMatch =
    /\|\s*Craft Tier\s*\|\s*`?(high-craft|functional|minimal)`?\s*\|/i.exec(markdown) ??
    /\bcraftTier\s*[:=]\s*["'`]?(high-craft|functional|minimal)\b/i.exec(markdown);

  const mentionsWebUi =
    /\|\s*Domain\s*\|\s*`?web_app`?\s*\|/i.test(markdown) ||
    /\b(?:web-ui|web_app|Next\.js|React|Vue|Svelte|Astro)\b/i.test(markdown);

  if (tierMatch?.[1] !== undefined) {
    const craftTier = tierMatch[1].toLowerCase() as CraftTier;
    if (craftTier === "high-craft") {
      return { isWebUi: true, craftTier, craftAudit: true, securityHeadersAudit: true };
    }
    if (craftTier === "functional") {
      return { isWebUi: true, craftTier, craftAudit: false, securityHeadersAudit: true };
    }
    return { isWebUi: mentionsWebUi, craftTier: "minimal", craftAudit: false, securityHeadersAudit: false };
  }

  const hasHighCraftLock =
    /\b(?:High[- ]Craft|Visual Archetype|Motion Choreography|product-stage|editorial-studio|interactive-engineering-lab)\b/i.test(
      markdown
    );
  const hasOwaspLock =
    /\b(?:OWASP|Content-Security-Policy|X-Content-Type-Options|Referrer-Policy)\b/i.test(markdown);

  if (hasHighCraftLock && mentionsWebUi) {
    return {
      isWebUi: true,
      craftTier: "high-craft",
      craftAudit: true,
      securityHeadersAudit: true
    };
  }
  if (hasOwaspLock && mentionsWebUi) {
    return {
      isWebUi: true,
      craftTier: "functional",
      craftAudit: false,
      securityHeadersAudit: true
    };
  }
  return {
    isWebUi: mentionsWebUi,
    craftTier: "minimal",
    craftAudit: false,
    securityHeadersAudit: false
  };
}

/**
 * Determines whether a compiled blueprint represents a standard or high-craft web build
 * subject to multi-milestone vertical-slice enforcement.
 */
export function isMultiMilestoneWebBuild(
  project: ProjectState,
  blueprint: BlueprintContract
): boolean {
  if (!isWebUiProject(project, { categories: blueprint.categories })) {
    return false;
  }

  if (blueprint.craftTier !== undefined) {
    return blueprint.craftTier === "high-craft";
  }

  return classifyCraftTier(project, { blueprint }) === "high-craft";
}

/**
 * Validates that user-supplied content provides real details (name/brand, projects/work,
 * and a contact destination) rather than an empty or placeholder stub.
 */
export function hasRealUserContent(rawText: string): boolean {
  const trimmed = rawText.trim();
  if (trimmed.length < 16 || TRIVIAL_NON_CONTENT_RE.test(trimmed)) {
    return false;
  }

  if (BEST_DEFAULTS_PHRASE_RE.test(trimmed) && !CONTACT_DESTINATION_RE.test(trimmed)) {
    return false;
  }

  if (!CONTACT_DESTINATION_RE.test(trimmed)) {
    return false;
  }

  const withoutUrlsOrEmails = trimmed
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  const words = withoutUrlsOrEmails.split(/\s+/).filter((w) => w.length >= 2);
  return withoutUrlsOrEmails.length >= 10 && words.length >= 2;
}

/**
 * Checks whether a web UI/showcase project has either verified real user content
 * or explicit opt-in to placeholder copy before unlocking compile_blueprint.
 */
export function hasUiContentOrExplicitPlaceholder(
  state: Pick<ProjectState, "decode" | "interrogate">
): boolean {
  if (!isWebUiProject(state)) {
    return true;
  }

  const interrogate = state.interrogate;
  if (interrogate === undefined) {
    return false;
  }

  if (interrogate.usePlaceholderCopy === true || interrogate.contentVerified === true) {
    return true;
  }

  // Backward compatibility for legacy v1.1.0 persisted web_app states recorded before visual archetypes.
  const isLegacyWebState =
    interrogate.usePlaceholderCopy === undefined &&
    interrogate.contentVerified === undefined &&
    interrogate.visualArchetype === undefined &&
    interrogate.rounds.some((round) =>
      round.questions.some((question) => question.includes("web-rendering-model"))
    );
  if (isLegacyWebState) {
    return true;
  }

  for (const locked of interrogate.lockedRequirements) {
    if (/^\[round-\d+:use-placeholder-copy\]\s*true$/i.test(locked.trim())) {
      return true;
    }
    const contentMatch = /^\[round-\d+:content-brand-projects-contact\]\s*(.+)$/i.exec(
      locked.trim()
    );
    if (contentMatch?.[1] !== undefined && hasRealUserContent(contentMatch[1])) {
      return true;
    }
  }

  return false;
}

/**
 * Resolves the locked VisualArchetype from interrogation state, defaulting to Product Stage.
 */
export function resolveVisualArchetype(state: ProjectState): VisualArchetype {
  if (state.interrogate?.visualArchetype !== undefined) {
    return state.interrogate.visualArchetype;
  }

  for (const locked of state.interrogate?.lockedRequirements ?? []) {
    const match = /^\[round-\d+:visual-archetype\]\s*(.+)$/i.exec(locked.trim());
    const raw = match?.[1]?.trim().toLowerCase();
    if (
      raw === "product-stage" ||
      raw === "editorial-studio" ||
      raw === "interactive-engineering-lab"
    ) {
      return raw;
    }
  }

  return "product-stage";
}

export function isBestDefaultsRequest(rawValue: string): boolean {
  return BEST_DEFAULTS_PHRASE_RE.test(rawValue.trim());
}

export function getDefaultMotionChoreography(
  archetype: VisualArchetype
): MotionChoreographyEntry[] {
  return ARCHETYPE_PROFILES[archetype].defaultMotionChoreography.map((entry) => ({ ...entry }));
}

export function getDefaultVisualAssetPlan(
  archetype: VisualArchetype
): VisualAssetPlanEntry[] {
  return ARCHETYPE_PROFILES[archetype].defaultVisualAssetPlan.map((entry) => ({ ...entry }));
}

export function findBannedWebCliche(text: string): string | undefined {
  for (const pattern of BANNED_WEB_CLICHE_PATTERNS) {
    if (pattern.regex.test(text)) {
      return pattern.label;
    }
  }
  return undefined;
}
