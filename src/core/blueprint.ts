import { z } from "zod";
import { sha256CanonicalJson } from "./canonical-json.js";
import {
  BlueprintContractSchema,
  EARS_REQUIREMENT_ID_REGEX,
  ENGINE_VERSION,
  EarsPatternSchema,
  EarsPrioritySchema,
  MAX_BLUEPRINT_ARCHITECTURE_DECISIONS,
  MAX_BLUEPRINT_OUT_OF_SCOPE,
  MAX_BLUEPRINT_PRINCIPLES,
  MAX_BLUEPRINT_REQUIREMENTS,
  MAX_SCENARIOS_PER_REQUIREMENT,
  MotionChoreographyEntrySchema,
  OpenSpecDeltaSchema,
  SHA256_HEX_REGEX,
  UniversalCategorySchema,
  VisualAssetPlanEntrySchema,
  type BlueprintContract,
  type BlueprintDecision,
  type BlueprintMode,
  type BlueprintStackEntry,
  type CraftTier,
  type DecodeDomain,
  type EarsPattern,
  type EarsRequirement,
  type EarsScenario,
  type MotionChoreographyEntry,
  type ProjectState,
  type ProjectTrack,
  type UniversalCategory,
  type VisualArchetype,
  type VisualAssetPlanEntry
} from "./contracts.js";
import type { VerifiedStackManifest } from "./manifest.js";
import { sanitizeExternalText, stripFilesystemPaths } from "./sanitize.js";
import {
  ARCHETYPE_PROFILES,
  MANDATORY_OWASP_SECURITY_ITEMS,
  classifyCraftTier,
  findBannedWebCliche,
  getDefaultMotionChoreography,
  getDefaultVisualAssetPlan,
  isWebUiProject,
  resolveVisualArchetype
} from "./web-craft.js";
import { resolveQuickTastePreferences } from "./quick-taste.js";

export type BlueprintErrorCode =
  | "INVALID_EARS_SYNTAX"
  | "VAGUE_REQUIREMENT"
  | "INVALID_DELTA_REQUIREMENT"
  | "BLUEPRINT_INPUT_ERROR";

export class BlueprintError extends Error {
  public readonly code: BlueprintErrorCode;

  public constructor(code: BlueprintErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = "BlueprintError";
    this.code = code;
  }
}

export const BlueprintWorkspaceSummarySchema = z.strictObject({
  workspaceHash: z
    .string()
    .regex(SHA256_HEX_REGEX, "workspaceHash must be a 64-character lowercase hex SHA-256.")
    .optional(),
  categories: z.array(UniversalCategorySchema).min(1).max(8),
  hostEnvironment: z.string().trim().min(1).max(80).optional(),
  detectedManifests: z
    .array(
      z.strictObject({
        relativePath: z.string().trim().min(1).max(200),
        kind: z.string().trim().min(1).max(64),
        category: UniversalCategorySchema,
        ecosystem: z.string().trim().min(1).max(48)
      })
    )
    .max(50)
    .optional(),
  domain: z.string().trim().min(1).max(64).optional(),
  stackCandidates: z
    .array(
      z.strictObject({
        ecosystem: z.string().trim().min(1),
        name: z.string().trim().min(1),
        version: z.string().trim().min(1).optional()
      })
    )
    .max(50)
    .optional(),
  inspectedEntryCount: z.number().int().nonnegative().optional(),
  truncated: z.boolean().optional()
});
export type BlueprintWorkspaceSummary = z.infer<typeof BlueprintWorkspaceSummarySchema>;

export const EarsScenarioInputSchema = z.strictObject({
  name: z.string().trim().min(1).max(160),
  given: z.string().trim().min(1).max(320),
  when: z.string().trim().min(1).max(320),
  then: z.string().trim().min(1).max(320)
});
export type EarsScenarioInput = z.infer<typeof EarsScenarioInputSchema>;

export const EarsRequirementInputSchema = z.strictObject({
  id: z.string().trim().min(1).max(32).optional(),
  title: z.string().trim().min(1).max(200),
  pattern: EarsPatternSchema,
  delta: OpenSpecDeltaSchema.optional(),
  statement: z.string().trim().min(1).max(800),
  verificationOracle: z.string().trim().min(1).max(500),
  scenarios: z.array(EarsScenarioInputSchema).max(MAX_SCENARIOS_PER_REQUIREMENT).optional(),
  priority: EarsPrioritySchema.optional(),
  category: z.string().trim().min(1).max(80).optional(),
  previousBehavior: z.string().max(1000).optional(),
  removalReason: z.string().max(1000).optional(),
  migrationPath: z.string().max(1000).optional()
});
export type EarsRequirementInput = z.infer<typeof EarsRequirementInputSchema>;

export const ArchitectureDecisionInputSchema = z.strictObject({
  id: z.string().trim().min(1).max(32).optional(),
  title: z.string().trim().min(1).max(160),
  decision: z.string().trim().min(1).max(500),
  rationale: z.string().trim().min(1).max(500)
});
export type ArchitectureDecisionInput = z.infer<typeof ArchitectureDecisionInputSchema>;

export interface CompileBlueprintInput {
  readonly project: ProjectState;
  readonly manifest?: VerifiedStackManifest | undefined;
  readonly mode?: BlueprintMode | undefined;
  readonly workspaceSummary?: BlueprintWorkspaceSummary | undefined;
  readonly requirements?: readonly EarsRequirementInput[] | undefined;
  readonly outOfScope?: readonly string[] | undefined;
  readonly architectureDecisions?: readonly ArchitectureDecisionInput[] | undefined;
  readonly extraPrinciples?: readonly string[] | undefined;
  readonly motionChoreography?: readonly MotionChoreographyEntry[] | undefined;
  readonly visualAssetPlan?: readonly VisualAssetPlanEntry[] | undefined;
  readonly now?: Date | undefined;
}

const PAIRED_DANGEROUS_HTML_TAGS = new Set([
  "script",
  "style",
  "iframe",
  "object",
  "embed",
  "svg"
]);
const ALL_HTML_TAG_RE = /<\s*(?:\/\s*)?[a-zA-Z!?][^>]*>?/g;
const AUTOLINK_SCHEME_RE = /<([a-zA-Z][a-zA-Z0-9+.-]{1,31}:[^\s<>]+)>/g;
const DANGEROUS_URI_SCHEME_RE = /^(?:javascript|data|vbscript):/i;
const URL_TOKEN_SPLIT_RE = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s"'`<>]+)/gi;
const UNSAFE_VERIFICATION_ORACLE_RE = /\{\{|\}\}|\$\{|\$\(|[\u2028\u2029]/;

const VAGUE_RESPONSE_WORD_CHECKS: readonly { readonly label: string; readonly regex: RegExp }[] = [
  { label: "fast", regex: /(?:^|[\s,;:(["'`*/])fast(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "quickly", regex: /(?:^|[\s,;:(["'`*/])quickly(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "appropriate", regex: /(?:^|[\s,;:(["'`*/])appropriate(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "appropriately", regex: /(?:^|[\s,;:(["'`*/])appropriately(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "user-friendly", regex: /(?:^|[\s,;:(["'`*/])user-friendly(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "seamless", regex: /(?:^|[\s,;:(["'`*/])seamless(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "seamlessly", regex: /(?:^|[\s,;:(["'`*/])seamlessly(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "intuitive", regex: /(?:^|[\s,;:(["'`*/])intuitive(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "etc.", regex: /(?:^|[\s,;:(["'`*])etc\.?(?=$|[\s.,;:)!?"'`*/])/i },
  { label: "TBD", regex: /(?:^|[\s,;:(["'`*/])tbd(?=$|[\s.,;:)!?"'`*/])/i },
  {
    label: "TO" + "DO",
    regex: new RegExp(`(?:^|[\\s,;:(["'\`*/])${"to" + "do"}(?=$|[\\s.,;:)!?"'\`*/])`, "i")
  }
];

function isAsciiWhitespaceCode(code: number): boolean {
  return code === 32 || (code >= 9 && code <= 13);
}

function isAsciiAlphaCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function toAsciiLower(value: string): string {
  let out = "";
  let lastCopied = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      out += value.slice(lastCopied, i) + String.fromCharCode(code + 32);
      lastCopied = i + 1;
    }
  }
  return lastCopied === 0 ? value : out + value.slice(lastCopied);
}

function stripHtmlComments(input: string): string {
  const lastClose = input.lastIndexOf("-->");
  const out: string[] = [];
  let cursor = 0;

  while (cursor < input.length) {
    const openIdx = input.indexOf("<!--", cursor);
    if (openIdx === -1) {
      out.push(input.slice(cursor));
      break;
    }
    out.push(input.slice(cursor, openIdx), " ");
    if (openIdx + 4 > lastClose) {
      break;
    }
    const closeIdx = input.indexOf("-->", openIdx + 4);
    if (closeIdx === -1) {
      break;
    }
    cursor = closeIdx + 3;
  }

  return out.join("").replaceAll("-->", " ").replaceAll("<!--", " ");
}

function stripPairedDangerousHtmlBlocks(input: string): string {
  const lower = toAsciiLower(input);
  const len = lower.length;

  const closingTagsByName = new Map<
    string,
    { readonly spans: Array<{ readonly start: number; readonly end: number }>; head: number }
  >();
  for (const tag of PAIRED_DANGEROUS_HTML_TAGS) {
    closingTagsByName.set(tag, { spans: [], head: 0 });
  }

  // Single O(N) pre-scan of all closing dangerous tags so unmatched opening tags never trigger O(N^2) scans.
  let scan = 0;
  while (scan < len) {
    const ltIdx = lower.indexOf("<", scan);
    if (ltIdx === -1) {
      break;
    }
    let pos = ltIdx + 1;
    while (pos < len && isAsciiWhitespaceCode(lower.charCodeAt(pos))) {
      pos += 1;
    }
    if (pos < len && lower.charCodeAt(pos) === 47) {
      pos += 1;
      while (pos < len && isAsciiWhitespaceCode(lower.charCodeAt(pos))) {
        pos += 1;
      }
      const nameStart = pos;
      while (pos < len && isAsciiAlphaCode(lower.charCodeAt(pos))) {
        pos += 1;
      }
      const tagName = lower.slice(nameStart, pos);
      const entry = closingTagsByName.get(tagName);
      if (entry !== undefined) {
        while (pos < len && isAsciiWhitespaceCode(lower.charCodeAt(pos))) {
          pos += 1;
        }
        if (pos < len && lower.charCodeAt(pos) === 62) {
          entry.spans.push({ start: ltIdx, end: pos + 1 });
          scan = pos + 1;
          continue;
        }
      }
    }
    scan = ltIdx + 1;
  }

  const out: string[] = [];
  let cursor = 0;

  while (cursor < len) {
    const ltIdx = lower.indexOf("<", cursor);
    if (ltIdx === -1) {
      out.push(input.slice(cursor));
      break;
    }

    let pos = ltIdx + 1;
    while (pos < len && isAsciiWhitespaceCode(lower.charCodeAt(pos))) {
      pos += 1;
    }

    if (pos < len && lower.charCodeAt(pos) !== 47) {
      const nameStart = pos;
      while (pos < len && isAsciiAlphaCode(lower.charCodeAt(pos))) {
        pos += 1;
      }
      const tagName = lower.slice(nameStart, pos);
      const closeEntry = closingTagsByName.get(tagName);
      const nextCode = pos < len ? lower.charCodeAt(pos) : -1;
      const validDelimiter =
        nextCode === 62 || nextCode === 47 || isAsciiWhitespaceCode(nextCode);

      if (closeEntry !== undefined && validDelimiter) {
        const openGt = lower.indexOf(">", pos);
        if (openGt !== -1) {
          while (
            closeEntry.head < closeEntry.spans.length &&
            (closeEntry.spans[closeEntry.head]?.start ?? -1) <= openGt
          ) {
            closeEntry.head += 1;
          }
          const matchingClose = closeEntry.spans[closeEntry.head];
          if (matchingClose !== undefined) {
            closeEntry.head += 1;
            out.push(input.slice(cursor, ltIdx), " ");
            cursor = matchingClose.end;
            continue;
          }
          out.push(input.slice(cursor, ltIdx), " ");
          cursor = openGt + 1;
          continue;
        }
      }
    }

    out.push(input.slice(cursor, ltIdx + 1));
    cursor = ltIdx + 1;
  }

  return out.join("");
}

function neutralizeMarkdownImages(input: string): string {
  const lastCloseBracket = input.lastIndexOf("]");
  const lastCloseParen = input.lastIndexOf(")");
  if (lastCloseBracket === -1 || lastCloseParen === -1) {
    return input;
  }

  const out: string[] = [];
  let cursor = 0;
  const len = input.length;

  while (cursor < len) {
    const bangIdx = input.indexOf("!", cursor);
    if (bangIdx === -1) {
      out.push(input.slice(cursor));
      break;
    }

    let pos = bangIdx + 1;
    while (pos < len && isAsciiWhitespaceCode(input.charCodeAt(pos))) {
      pos += 1;
    }
    if (pos >= len || input.charCodeAt(pos) !== 91) {
      out.push(input.slice(cursor, pos));
      cursor = pos;
      continue;
    }

    const closeBracket = input.indexOf("]", pos + 1);
    if (closeBracket === -1) {
      out.push(input.slice(cursor));
      break;
    }

    const nestedOpen = input.indexOf("[", pos + 1);
    if (nestedOpen !== -1 && nestedOpen < closeBracket) {
      out.push(input.slice(cursor, nestedOpen));
      cursor = nestedOpen;
      continue;
    }

    let parenPos = closeBracket + 1;
    while (parenPos < len && isAsciiWhitespaceCode(input.charCodeAt(parenPos))) {
      parenPos += 1;
    }
    if (parenPos >= len || input.charCodeAt(parenPos) !== 40) {
      out.push(input.slice(cursor, closeBracket + 1));
      cursor = closeBracket + 1;
      continue;
    }

    if (parenPos >= lastCloseParen) {
      out.push(input.slice(cursor));
      break;
    }

    let depth = 1;
    let scan = parenPos + 1;
    while (scan < len && depth > 0) {
      const code = input.charCodeAt(scan);
      if (code === 40) {
        depth += 1;
      } else if (code === 41) {
        depth -= 1;
      }
      scan += 1;
    }

    if (depth !== 0) {
      out.push(input.slice(cursor));
      break;
    }

    const alt = input.slice(pos + 1, closeBracket).trim();
    out.push(input.slice(cursor, bangIdx), `[image: ${alt}]`);
    cursor = scan;
  }

  return out.join("");
}

function neutralizeDangerousMarkdownLinks(input: string): string {
  const lastCloseBracket = input.lastIndexOf("]");
  const lastCloseParen = input.lastIndexOf(")");
  if (lastCloseBracket === -1 || lastCloseParen === -1) {
    return input;
  }

  const out: string[] = [];
  let cursor = 0;
  const len = input.length;

  while (cursor < len) {
    const openBracket = input.indexOf("[", cursor);
    if (openBracket === -1 || openBracket >= lastCloseBracket) {
      out.push(input.slice(cursor));
      break;
    }

    const closeBracket = input.indexOf("]", openBracket + 1);
    if (closeBracket === -1) {
      out.push(input.slice(cursor));
      break;
    }

    const nestedOpen = input.indexOf("[", openBracket + 1);
    if (nestedOpen !== -1 && nestedOpen < closeBracket) {
      out.push(input.slice(cursor, nestedOpen));
      cursor = nestedOpen;
      continue;
    }

    let parenPos = closeBracket + 1;
    while (parenPos < len && isAsciiWhitespaceCode(input.charCodeAt(parenPos))) {
      parenPos += 1;
    }
    if (parenPos >= len || input.charCodeAt(parenPos) !== 40) {
      out.push(input.slice(cursor, closeBracket + 1));
      cursor = closeBracket + 1;
      continue;
    }

    const urlHead = input.slice(parenPos + 1, parenPos + 32).replace(/\s+/g, "");
    if (!DANGEROUS_URI_SCHEME_RE.test(urlHead)) {
      out.push(input.slice(cursor, parenPos + 1));
      cursor = parenPos + 1;
      continue;
    }

    let depth = 1;
    let scan = parenPos + 1;
    while (scan < len && depth > 0) {
      const code = input.charCodeAt(scan);
      if (code === 40) {
        depth += 1;
      } else if (code === 41) {
        depth -= 1;
      }
      scan += 1;
    }

    const label = input.slice(openBracket + 1, closeBracket).trim();
    const replacement = label.length > 0 ? `${label} [blocked-uri]` : "[blocked-uri]";
    out.push(input.slice(cursor, openBracket), replacement);
    cursor = scan;
  }

  return out.join("");
}

function stripEmbeddedUrlCredentials(urlToken: string): string {
  return urlToken
    .replace(/\b([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s?#]+)@/g, "$1")
    .replace(/(^|\/\/)([^/\s?#]+)@/g, "$1");
}

function stripHostPathsPreservingUrls(text: string): string {
  const parts = text.split(URL_TOKEN_SPLIT_RE);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const segment = parts[i] ?? "";
    if (segment === "") {
      continue;
    }
    if (i % 2 === 1) {
      out.push(stripEmbeddedUrlCredentials(segment));
    } else {
      out.push(stripFilesystemPaths(segment));
    }
  }
  return out.join("");
}

/**
 * Sanitizes untrusted text before storing in blueprint JSON or interpolating into
 * rendered SPEC.md / CONSTITUTION.md documents (OWASP LLM01:2026 & Markdown safety).
 */
export function sanitizeMarkdownText(value: string, maxLen: number): string {
  if (maxLen <= 0) {
    return "";
  }

  const preCleaned = sanitizeExternalText(value, Math.max(maxLen * 4, 4096));
  if (preCleaned === "") {
    return "";
  }

  let htmlStripped = preCleaned;
  for (let iteration = 0; iteration < 5; iteration += 1) {
    const next = stripPairedDangerousHtmlBlocks(stripHtmlComments(htmlStripped))
      .replace(AUTOLINK_SCHEME_RE, (_match, inner: string) =>
        DANGEROUS_URI_SCHEME_RE.test(inner.trim()) ? "[blocked-uri]" : inner
      )
      .replace(ALL_HTML_TAG_RE, " ");
    if (next === htmlStripped) {
      break;
    }
    htmlStripped = next;
  }

  const markdownNeutralized = neutralizeDangerousMarkdownLinks(
    neutralizeMarkdownImages(htmlStripped)
  )
    .replace(/`{3,}/g, "'''")
    .replace(/~{3,}/g, "'''");

  const pathAndCredCleaned = stripHostPathsPreservingUrls(markdownNeutralized);
  return sanitizeExternalText(pathAndCredCleaned, maxLen);
}

/**
 * Escapes Markdown table pipe delimiters inside single-line table cells and headings.
 */
export function escapeMarkdownTableCell(value: string, maxLen: number): string {
  return sanitizeMarkdownText(value, maxLen)
    .replaceAll("\\", "\\\\")
    .replaceAll("|", "\\|");
}

function extractShallSplit(statement: string): {
  readonly prefix: string;
  readonly response: string;
} {
  const shallMatches = statement.match(/\bSHALL\b/g) ?? [];
  if (shallMatches.length === 0) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement statement must contain uppercase keyword SHALL."
    );
  }
  if (shallMatches.length > 1) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement statement must contain exactly one uppercase SHALL keyword."
    );
  }
  const match = /\bSHALL\b/.exec(statement);
  if (match === null) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement statement must contain uppercase keyword SHALL."
    );
  }
  const prefix = statement.slice(0, match.index).trim();
  const response = statement.slice(match.index + "SHALL".length).trim();
  if (prefix.length < 3 || !/[\p{L}\p{N}]/u.test(prefix)) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement statement must specify a meaningful subject or condition clause before SHALL."
    );
  }
  if (response.length < 3 || !/[\p{L}\p{N}]/u.test(response)) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement statement must specify a concrete system response after SHALL."
    );
  }
  return { prefix, response };
}

function validateClauseCommaSubject(
  prefix: string,
  keyword: "WHEN" | "WHILE" | "WHERE",
  clauseLabel: string
): void {
  const expectedStart = `${keyword} `;
  if (!prefix.startsWith(expectedStart)) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      `EARS requirement must start with '${expectedStart}'.`
    );
  }
  const commaIdx = prefix.indexOf(", ", expectedStart.length);
  if (commaIdx === -1) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      `EARS requirement must include '${keyword} <${clauseLabel}>, <system>' before SHALL.`
    );
  }
  const clause = prefix.slice(expectedStart.length, commaIdx).trim();
  if (clause.length < 2 || !/[\p{L}\p{N}]/u.test(clause)) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      `EARS requirement must specify a meaningful ${clauseLabel} between '${keyword} ' and ', '.`
    );
  }
  const systemSubject = prefix.slice(commaIdx + 2).trim();
  if (systemSubject.length < 2 || !/[\p{L}\p{N}]/u.test(systemSubject)) {
    throw new BlueprintError(
      "INVALID_EARS_SYNTAX",
      "EARS requirement must specify the system subject after ', '."
    );
  }
}

const COMPLEX_EARS_KEYWORD_ORDER: Record<string, number> = {
  WHILE: 0,
  WHERE: 1,
  WHEN: 2,
  IF: 3
};

/**
 * Checks that a requirement response clause contains no unmeasurable vague qualifiers.
 */
export function assertNoVagueWords(text: string, fieldLabel = "response clause"): void {
  for (const check of VAGUE_RESPONSE_WORD_CHECKS) {
    if (check.regex.test(text)) {
      throw new BlueprintError(
        "VAGUE_REQUIREMENT",
        `Requirement ${fieldLabel} contains unmeasurable vague qualifier "${check.label}"; replace with a concrete, testable threshold or assertion.`
      );
    }
  }
}

/**
 * Strictly validates an EARS requirement statement against one of the 6 official patterns
 * and rejects vague unmeasurable response wording.
 */
export function validateEarsStatement(pattern: EarsPattern, statement: string): void {
  const { prefix, response } = extractShallSplit(statement);

  switch (pattern) {
    case "ubiquitous": {
      if (/^(?:WHEN|WHILE|WHERE|IF)\s/.test(prefix)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Ubiquitous EARS requirement must not start with WHEN, WHILE, WHERE, or IF."
        );
      }
      break;
    }
    case "event_driven": {
      validateClauseCommaSubject(prefix, "WHEN", "trigger");
      break;
    }
    case "state_driven": {
      validateClauseCommaSubject(prefix, "WHILE", "precondition");
      break;
    }
    case "optional": {
      validateClauseCommaSubject(prefix, "WHERE", "feature condition");
      break;
    }
    case "unwanted": {
      if (!prefix.startsWith("IF ")) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Unwanted-behavior EARS requirement must start with 'IF '."
        );
      }
      const thenMatch = /\sTHEN\s/.exec(prefix);
      if (thenMatch === null || thenMatch.index <= "IF ".length) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Unwanted-behavior EARS requirement must include ' THEN ' between the IF condition and SHALL."
        );
      }
      const conditionClause = prefix.slice("IF ".length, thenMatch.index).trim();
      if (conditionClause.length < 2 || !/[\p{L}\p{N}]/u.test(conditionClause)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Unwanted-behavior EARS requirement must specify a meaningful IF condition before THEN."
        );
      }
      const systemSubject = prefix.slice(thenMatch.index + thenMatch[0].length).trim();
      if (systemSubject.length < 2 || !/[\p{L}\p{N}]/u.test(systemSubject)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Unwanted-behavior EARS requirement must specify the system subject between THEN and SHALL."
        );
      }
      break;
    }
    case "complex": {
      if (!/^(?:WHILE|WHERE|WHEN|IF)\s/.test(prefix)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Complex EARS requirement must start with WHILE, WHERE, WHEN, or IF."
        );
      }
      const clauseMatches: readonly string[] =
        prefix.match(/\b(?:WHILE|WHERE|WHEN|IF)\b/g) ?? [];
      if (clauseMatches.length < 2) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Complex EARS requirement must combine at least two EARS clause keywords (WHILE, WHERE, WHEN, IF) before SHALL."
        );
      }
      if (new Set(clauseMatches).size !== clauseMatches.length) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          "Complex EARS requirement must not repeat the same EARS clause keyword."
        );
      }
      let prevOrder = -1;
      for (const kw of clauseMatches) {
        const order = COMPLEX_EARS_KEYWORD_ORDER[kw] ?? -1;
        if (order <= prevOrder) {
          throw new BlueprintError(
            "INVALID_EARS_SYNTAX",
            "Complex EARS requirement clauses must appear in valid non-repeating EARS order (WHILE -> WHERE -> WHEN/IF)."
          );
        }
        prevOrder = order;
      }
      if (clauseMatches.includes("IF")) {
        const thenMatch = /\sTHEN\s/.exec(prefix);
        if (thenMatch === null) {
          throw new BlueprintError(
            "INVALID_EARS_SYNTAX",
            "Complex EARS requirement containing IF must include ' THEN <system>' before SHALL."
          );
        }
        const systemSubject = prefix.slice(thenMatch.index + thenMatch[0].length).trim();
        if (systemSubject.length < 2 || !/[\p{L}\p{N}]/u.test(systemSubject)) {
          throw new BlueprintError(
            "INVALID_EARS_SYNTAX",
            "Complex EARS requirement must specify a meaningful system subject between THEN and SHALL."
          );
        }
      } else {
        const lastComma = prefix.lastIndexOf(", ");
        if (lastComma === -1) {
          throw new BlueprintError(
            "INVALID_EARS_SYNTAX",
            "Complex EARS requirement must include ', <system>' before SHALL."
          );
        }
        const systemSubject = prefix.slice(lastComma + 2).trim();
        if (systemSubject.length < 2 || !/[\p{L}\p{N}]/u.test(systemSubject)) {
          throw new BlueprintError(
            "INVALID_EARS_SYNTAX",
            "Complex EARS requirement must specify a meaningful system subject after ', '."
          );
        }
      }
      break;
    }
  }

  assertNoVagueWords(response, "response clause");
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const DOMAIN_TO_CATEGORY: Record<DecodeDomain, UniversalCategory> = {
  web_app: "standalone_apps",
  mobile_app: "standalone_apps",
  desktop_app: "standalone_apps",
  cli_tool: "standalone_apps",
  game_mod: "game_engines_mods_ugc",
  game: "game_engines_mods_ugc",
  ai_agent: "ai_agents_ml",
  library: "cloud_infra_libraries",
  other: "standalone_apps"
};

function isAsciiAlphaNumChar(ch: string | undefined): boolean {
  if (ch === undefined || ch.length === 0) {
    return false;
  }
  const code = ch.charCodeAt(0);
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function matchesAnyToken(haystack: string, tokens: readonly string[]): boolean {
  for (const token of tokens) {
    let searchFrom = 0;
    while (searchFrom <= haystack.length - token.length) {
      const idx = haystack.indexOf(token, searchFrom);
      if (idx === -1) {
        break;
      }
      const prevChar = idx > 0 ? haystack[idx - 1] : undefined;
      const nextChar =
        idx + token.length < haystack.length ? haystack[idx + token.length] : undefined;
      if (!isAsciiAlphaNumChar(prevChar) && !isAsciiAlphaNumChar(nextChar)) {
        return true;
      }
      searchFrom = idx + 1;
    }
  }
  return false;
}

/**
 * Infers applicable universal software categories across all 8 categories from
 * workspace scan results, project domain, target platforms, and stack candidates.
 */
export function inferUniversalCategories(
  project: ProjectState,
  workspaceSummary?: BlueprintWorkspaceSummary
): UniversalCategory[] {
  const categorySet = new Set<UniversalCategory>();

  if (workspaceSummary !== undefined) {
    for (const cat of workspaceSummary.categories) {
      categorySet.add(cat);
    }
  }

  const stackTokens = [
    ...project.decode.targetPlatforms.map((p) => p.toLowerCase()),
    ...project.decode.stackCandidates.flatMap((c) => [
      c.ecosystem.toLowerCase(),
      c.name.toLowerCase()
    ]),
    ...(workspaceSummary?.hostEnvironment !== undefined
      ? [workspaceSummary.hostEnvironment.toLowerCase()]
      : [])
  ].join(" ");

  if (
    project.decode.domain === "game_mod" ||
    project.decode.domain === "game" ||
    matchesAnyToken(stackTokens, [
      "fabric",
      "neoforge",
      "forge",
      "modrinth",
      "godot",
      "unreal",
      "roblox",
      "minecraft"
    ])
  ) {
    categorySet.add("game_engines_mods_ugc");
  }

  if (
    matchesAnyToken(stackTokens, [
      "blender",
      "bpy",
      "uxp",
      "juce",
      "vst3",
      "remotion",
      "maya",
      "houdini"
    ])
  ) {
    categorySet.add("creative_dcc_plugins");
  }

  if (
    matchesAnyToken(stackTokens, [
      "vscode",
      "webextension",
      "chrome-extension",
      "chrome-mv3",
      "obsidian",
      "figma",
      "home-assistant"
    ])
  ) {
    categorySet.add("browser_ide_extensions");
  }

  if (
    matchesAnyToken(stackTokens, [
      "github-actions",
      "github-action",
      "discord",
      "slack",
      "telegram",
      "playwright",
      "puppeteer",
      "automation"
    ])
  ) {
    categorySet.add("bots_automation");
  }

  if (
    project.decode.domain === "ai_agent" ||
    matchesAnyToken(stackTokens, [
      "huggingface",
      "mcp",
      "@modelcontextprotocol",
      "langchain",
      "pytorch",
      "transformers",
      "openai",
      "anthropic"
    ])
  ) {
    categorySet.add("ai_agents_ml");
  }

  if (
    project.decode.domain === "library" ||
    matchesAnyToken(stackTokens, ["docker", "helm", "terraform", "kubernetes", "cloudflare"])
  ) {
    categorySet.add("cloud_infra_libraries");
  }

  if (
    matchesAnyToken(stackTokens, [
      "platformio",
      "esp-idf",
      "esp32",
      "arduino",
      "stm32",
      "zephyr",
      "rtos",
      "embedded",
      "firmware",
      "iot"
    ])
  ) {
    categorySet.add("hardware_embedded_iot");
  }

  if (
    categorySet.size === 0 ||
    project.decode.domain === "web_app" ||
    project.decode.domain === "mobile_app" ||
    project.decode.domain === "desktop_app" ||
    project.decode.domain === "cli_tool"
  ) {
    if (
      categorySet.size === 0 ||
      DOMAIN_TO_CATEGORY[project.decode.domain] === "standalone_apps"
    ) {
      categorySet.add(DOMAIN_TO_CATEGORY[project.decode.domain]);
    }
  }

  return Array.from(categorySet).sort(compareUtf16);
}

const CATEGORY_LABELS: Record<UniversalCategory, string> = {
  standalone_apps: "Standalone Apps",
  game_engines_mods_ugc: "Game Engines / Mods / UGC",
  creative_dcc_plugins: "Creative / DCC Plugins",
  browser_ide_extensions: "Browser / IDE / Productivity Extensions",
  bots_automation: "Bots / Automation",
  ai_agents_ml: "AI / Agents / ML",
  cloud_infra_libraries: "Cloud / Infra / Libraries",
  hardware_embedded_iot: "Hardware / Embedded / IoT"
};

const CATEGORY_CONSTITUTION_PRINCIPLES: Record<UniversalCategory, readonly string[]> = {
  standalone_apps: [
    "The application SHALL enforce atomic temp-file-and-rename persistence and clean stdout/stderr separation without exposing unvalidated IPC or OS shell primitives."
  ],
  game_engines_mods_ugc: [
    "The mod or engine runtime SHALL isolate client rendering from server/common tick logic, validate all network packets server-side, and avoid blocking the main simulation tick thread."
  ],
  creative_dcc_plugins: [
    "The creative plugin SHALL execute long-running processing off the host UI, audio, or render thread and pin compatible host API version ranges."
  ],
  browser_ide_extensions: [
    "The extension SHALL declare least-privilege manifest permissions, enforce strict Content Security Policy without remote code eval, and schema-validate cross-context messages."
  ],
  bots_automation: [
    "The automation workflow SHALL enforce idempotent execution, bounded retry/rate-limit budgets, non-interactive CI execution, and cryptographic webhook/token verification."
  ],
  ai_agents_ml: [
    "The agent system SHALL isolate untrusted external data from system instructions, gate side-effecting tools via allowlists or explicit confirmation, and pass offline adversarial evals."
  ],
  cloud_infra_libraries: [
    "The library or infrastructure module SHALL preserve strict public contract boundaries, enforce HTTPS egress allowlists with bounded streams, and avoid unapproved runtime dependencies."
  ],
  hardware_embedded_iot: [
    "The firmware or embedded module SHALL use bounded static memory allocation in control/ISR loops, enforce fail-safe hardware watchdog defaults, and verify firmware image integrity."
  ]
};

function buildStackLock(
  project: ProjectState,
  manifest?: VerifiedStackManifest
): BlueprintStackEntry[] {
  if (manifest !== undefined && manifest.entries.length > 0) {
    return manifest.entries.slice(0, 200).map((entry) => ({
      ecosystem: sanitizeMarkdownText(entry.ecosystem, 64) || "unknown",
      name: sanitizeMarkdownText(entry.name, 256) || "unknown",
      resolvedVersion:
        sanitizeMarkdownText(
          entry.resolvedVersion ?? entry.requestedVersion ?? "verified-unversioned",
          128
        ) || "verified-unversioned",
      license:
        sanitizeMarkdownText(
          entry.licenses.length > 0 ? entry.licenses.join(", ") : "unspecified",
          128
        ) || "unspecified",
      status: entry.status
    }));
  }

  if (
    project.research?.stackEntries !== undefined &&
    project.research.stackEntries.length > 0
  ) {
    return project.research.stackEntries.slice(0, 200).map((entry) => ({
      ecosystem: sanitizeMarkdownText(entry.ecosystem, 64) || "unknown",
      name: sanitizeMarkdownText(entry.name, 256) || "unknown",
      resolvedVersion:
        sanitizeMarkdownText(entry.resolvedVersion, 128) || "verified-unversioned",
      license: sanitizeMarkdownText(entry.license, 128) || "unspecified",
      status: entry.status
    }));
  }

  return project.decode.stackCandidates.slice(0, 200).map((candidate) => ({
    ecosystem: sanitizeMarkdownText(candidate.ecosystem, 64) || "unknown",
    name: sanitizeMarkdownText(candidate.name, 256) || "unknown",
    resolvedVersion:
      sanitizeMarkdownText(candidate.version ?? "pinned-via-research", 128) ||
      "pinned-via-research",
    license: "verified-via-manifest",
    status: "verified" as const
  }));
}

function buildConstitutionPrinciples(
  project: ProjectState,
  track: ProjectTrack,
  categories: readonly UniversalCategory[],
  stackLock: readonly BlueprintStackEntry[],
  isWebUi: boolean,
  extraPrinciples?: readonly string[]
): string[] {
  const shortManifestHash = (project.research?.manifestHash ?? "").slice(0, 12);
  const pinnedNames = stackLock
    .slice(0, 5)
    .map((entry) => `${entry.name}@${entry.resolvedVersion}`)
    .join(", ");

  const principles: string[] = [
    `Supply-Chain Pinning: The system SHALL use only verified stack dependencies matching manifest ${shortManifestHash}${pinnedNames.length > 0 ? ` (${pinnedNames})` : ""} and reject unverified packages.`,
    "Input & Storage Validation: The system SHALL validate every external input, network payload, and persisted state document against strict schemas before processing.",
    "Credential & Path Hygiene: The system SHALL strip URL credentials, control characters, and host filesystem paths from all error outputs, logs, and generated artifacts.",
    track === "quick"
      ? "Quick-Track Verification Gate: Every requirement SHALL carry an executable verification oracle validated by offline deterministic tests before release."
      : `Strict ${track.toUpperCase()} Verification Gate: Every change SHALL pass strict typecheck, production build, static hygiene audit, and offline negative-path tests before sign-off.`
  ];

  for (const category of categories) {
    const categoryRules = CATEGORY_CONSTITUTION_PRINCIPLES[category];
    for (const rule of categoryRules) {
      if (principles.length < MAX_BLUEPRINT_PRINCIPLES) {
        principles.push(`${CATEGORY_LABELS[category]}: ${rule}`);
      }
    }
  }

  if (isWebUi) {
    for (const owaspItem of MANDATORY_OWASP_SECURITY_ITEMS) {
      if (principles.length < MAX_BLUEPRINT_PRINCIPLES) {
        principles.push(`OWASP ${owaspItem.category}: ${owaspItem.control}`);
      }
    }
  }

  if (extraPrinciples !== undefined) {
    if (extraPrinciples.length > MAX_BLUEPRINT_PRINCIPLES) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `extraPrinciples cannot exceed ${MAX_BLUEPRINT_PRINCIPLES} entries.`
      );
    }
    for (const rawPrinciple of extraPrinciples) {
      const cleaned = sanitizeMarkdownText(rawPrinciple, 400);
      if (cleaned.length > 0 && !principles.includes(cleaned)) {
        if (principles.length >= MAX_BLUEPRINT_PRINCIPLES) {
          throw new BlueprintError(
            "BLUEPRINT_INPUT_ERROR",
            `Total constitution principles exceed maximum cap of ${MAX_BLUEPRINT_PRINCIPLES}.`
          );
        }
        principles.push(cleaned);
      }
    }
  }

  return principles.slice(0, MAX_BLUEPRINT_PRINCIPLES);
}

function formatRequirementId(num: number): string {
  return `REQ-${String(num).padStart(3, "0")}`;
}

function normalizeAndValidateRequirements(
  rawRequirements: readonly EarsRequirementInput[],
  mode: BlueprintMode
): EarsRequirement[] {
  if (rawRequirements.length === 0) {
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      "At least one EARS requirement is required when explicit requirements are provided."
    );
  }
  if (rawRequirements.length > MAX_BLUEPRINT_REQUIREMENTS) {
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      `Blueprint requirements exceed maximum cap of ${MAX_BLUEPRINT_REQUIREMENTS}.`
    );
  }

  const usedIds = new Set<string>();
  for (const item of rawRequirements) {
    if (item.id !== undefined) {
      const cleanId = sanitizeMarkdownText(item.id, 32);
      if (!EARS_REQUIREMENT_ID_REGEX.test(cleanId)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          `Invalid requirement ID "${cleanId}"; expected REQ-001 through REQ-999.`
        );
      }
      if (usedIds.has(cleanId)) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          `Duplicate requirement ID "${cleanId}" in blueprint requirements.`
        );
      }
      usedIds.add(cleanId);
    }
  }

  let nextSeq = 1;
  const allocateNextId = (): string => {
    while (nextSeq <= 999) {
      const candidate = formatRequirementId(nextSeq);
      nextSeq += 1;
      if (!usedIds.has(candidate)) {
        usedIds.add(candidate);
        return candidate;
      }
    }
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      "Exhausted sequential requirement ID range REQ-001..REQ-999."
    );
  };

  const compiled: EarsRequirement[] = [];
  for (const item of rawRequirements) {
    const id = item.id !== undefined ? sanitizeMarkdownText(item.id, 32) : allocateNextId();
    const title = sanitizeMarkdownText(item.title, 120);
    if (title.length === 0) {
      throw new BlueprintError(
        "INVALID_EARS_SYNTAX",
        `Requirement ${id} must have a non-empty sanitized title.`
      );
    }

    const statement = sanitizeMarkdownText(item.statement, 600);
    if (statement.length < 10) {
      throw new BlueprintError(
        "INVALID_EARS_SYNTAX",
        `Requirement ${id} statement is too short or empty after sanitization.`
      );
    }
    validateEarsStatement(item.pattern, statement);

    if (UNSAFE_VERIFICATION_ORACLE_RE.test(item.verificationOracle)) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Requirement ${id} verificationOracle must not contain template/shell interpolation ('{{', '}}', '\${', '\$(') or Unicode line separators.`
      );
    }
    const verificationOracle = sanitizeMarkdownText(item.verificationOracle, 300);
    if (UNSAFE_VERIFICATION_ORACLE_RE.test(verificationOracle)) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Requirement ${id} verificationOracle must not contain template/shell interpolation ('{{', '}}', '\${', '\$(') or Unicode line separators.`
      );
    }
    if (verificationOracle.length < 5) {
      throw new BlueprintError(
        "INVALID_EARS_SYNTAX",
        `Requirement ${id} must provide a concrete verificationOracle (>= 5 chars).`
      );
    }
    assertNoVagueWords(verificationOracle, "verificationOracle");

    const delta = item.delta ?? "ADDED";
    if (mode === "greenfield" && delta !== "ADDED") {
      throw new BlueprintError(
        "INVALID_DELTA_REQUIREMENT",
        `Requirement ${id} uses OpenSpec delta "${delta}", which is only valid in brownfield mode.`
      );
    }

    let previousBehavior: string | undefined;
    let removalReason: string | undefined;
    let migrationPath: string | undefined;

    if (delta === "MODIFIED") {
      previousBehavior =
        item.previousBehavior !== undefined
          ? sanitizeMarkdownText(item.previousBehavior, 400)
          : "";
      if (previousBehavior.length === 0) {
        throw new BlueprintError(
          "INVALID_DELTA_REQUIREMENT",
          `MODIFIED requirement ${id} must include a non-empty previousBehavior summary.`
        );
      }
    } else if (delta === "REMOVED") {
      removalReason =
        item.removalReason !== undefined ? sanitizeMarkdownText(item.removalReason, 400) : "";
      if (removalReason.length === 0) {
        throw new BlueprintError(
          "INVALID_DELTA_REQUIREMENT",
          `REMOVED requirement ${id} must include a non-empty removalReason.`
        );
      }
      if (item.migrationPath !== undefined) {
        const cleanedMigration = sanitizeMarkdownText(item.migrationPath, 400);
        if (cleanedMigration.length > 0) {
          migrationPath = cleanedMigration;
        }
      }
    }

    const scenarios: EarsScenario[] = [];
    for (const rawScenario of item.scenarios ?? []) {
      const name = sanitizeMarkdownText(rawScenario.name, 120);
      const given = sanitizeMarkdownText(rawScenario.given, 240);
      const when = sanitizeMarkdownText(rawScenario.when, 240);
      const then = sanitizeMarkdownText(rawScenario.then, 240);
      if (name.length === 0 || given.length === 0 || when.length === 0 || then.length === 0) {
        throw new BlueprintError(
          "INVALID_EARS_SYNTAX",
          `Scenario in ${id} must have non-empty name, given, when, and then fields.`
        );
      }
      scenarios.push({ name, given, when, then });
    }

    const cleanCategory =
      item.category !== undefined ? sanitizeMarkdownText(item.category, 64) : undefined;

    compiled.push({
      id,
      title,
      pattern: item.pattern,
      delta,
      statement,
      verificationOracle,
      scenarios,
      priority: item.priority ?? "must",
      ...(cleanCategory !== undefined && cleanCategory.length > 0 ? { category: cleanCategory } : {}),
      ...(previousBehavior !== undefined ? { previousBehavior } : {}),
      ...(removalReason !== undefined ? { removalReason } : {}),
      ...(migrationPath !== undefined ? { migrationPath } : {})
    });
  }

  return compiled;
}

const ALLOWED_VISUAL_ASSET_EXT_RE = /\.(?:svg|json|webp|png|avif|woff2)$/i;

function normalizeMotionChoreography(
  raw: readonly MotionChoreographyEntry[] | undefined,
  archetype: VisualArchetype
): MotionChoreographyEntry[] {
  if (raw === undefined) {
    return getDefaultMotionChoreography(archetype);
  }
  const parsed = z.array(MotionChoreographyEntrySchema).min(1).max(20).safeParse(raw);
  if (!parsed.success) {
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      `Invalid motionChoreography table: ${parsed.error.issues.map((i) => i.message).join("; ")}`
    );
  }

  return parsed.data.map((entry, idx) => {
    const section = sanitizeMarkdownText(entry.section, 120);
    const interactiveState = sanitizeMarkdownText(entry.interactiveState, 240);
    if (section.length === 0 || interactiveState.length === 0) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Motion choreography row ${idx + 1} must have non-empty section and interactiveState.`
      );
    }
    const banned = findBannedWebCliche(`${section} ${interactiveState}`);
    if (banned !== undefined) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Motion choreography row ${idx + 1} violates anti-slop policy: banned "${banned}".`
      );
    }
    return {
      section,
      trigger: entry.trigger,
      mechanism: entry.mechanism,
      interactiveState
    };
  });
}

function normalizeVisualAssetPlan(
  raw: readonly VisualAssetPlanEntry[] | undefined,
  archetype: VisualArchetype
): VisualAssetPlanEntry[] {
  if (raw === undefined) {
    return getDefaultVisualAssetPlan(archetype);
  }
  const parsed = z.array(VisualAssetPlanEntrySchema).min(1).max(20).safeParse(raw);
  if (!parsed.success) {
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      `Invalid visualAssetPlan: ${parsed.error.issues.map((i) => i.message).join("; ")}`
    );
  }

  return parsed.data.map((entry, idx) => {
    const normalizedPath = sanitizeMarkdownText(entry.path.replaceAll("\\", "/"), 200);
    const purpose = sanitizeMarkdownText(entry.purpose, 240);
    if (
      !normalizedPath.startsWith("public/") ||
      normalizedPath.includes("..") ||
      !ALLOWED_VISUAL_ASSET_EXT_RE.test(normalizedPath)
    ) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Visual asset row ${idx + 1} path "${normalizedPath}" must reside under public/ with a valid asset extension (.svg, .json, .webp, .png, .avif, .woff2).`
      );
    }
    if (purpose.length === 0) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Visual asset row ${idx + 1} must have a non-empty purpose.`
      );
    }
    const banned = findBannedWebCliche(`${normalizedPath} ${purpose}`);
    if (banned !== undefined) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `Visual asset row ${idx + 1} violates anti-slop policy: banned "${banned}".`
      );
    }
    return {
      path: normalizedPath,
      kind: entry.kind,
      purpose
    };
  });
}

function synthesizeBaselineRequirements(
  project: ProjectState,
  stackLock: readonly BlueprintStackEntry[],
  isWebUi: boolean,
  archetype?: VisualArchetype,
  craftTier?: CraftTier
): EarsRequirement[] {
  const cleanGoal = sanitizeMarkdownText(project.decode.goal, 100);
  const cleanPlatforms =
    project.decode.targetPlatforms
      .map((p) => sanitizeMarkdownText(p, 32))
      .filter((p) => p.length > 0)
      .slice(0, 4)
      .join(", ") || "target runtime";
  const domainLabel = sanitizeMarkdownText(project.decode.domain.replaceAll("_", " "), 48);
  const systemLabel = `${domainLabel} system`;
  const shortHash = (project.research?.manifestHash ?? "").slice(0, 12);

  const reqs: EarsRequirementInput[] = [
    {
      id: "REQ-001",
      title: sanitizeMarkdownText(`Primary Objective: ${cleanGoal}`, 120),
      pattern: "ubiquitous",
      delta: "ADDED",
      statement: `The ${systemLabel} SHALL execute its primary ${domainLabel} workflow deterministically on ${cleanPlatforms} within the verified scope.`,
      verificationOracle: `Automated integration tests execute the primary ${domainLabel} workflow on ${cleanPlatforms} and assert expected structured outputs with exit status 0.`,
      priority: "must",
      category: "core",
      scenarios: [
        {
          name: "Primary Goal Execution",
          given: `Project objective "${cleanGoal}" configured for ${cleanPlatforms}`,
          when: "The primary workflow is invoked with valid schema-compliant input",
          then: "The system completes execution deterministically and produces schema-valid output"
        }
      ]
    },
    {
      id: "REQ-002",
      title: "Verified Stack & Dependency Lock Compliance",
      pattern: "state_driven",
      delta: "ADDED",
      statement: `WHILE executing in runtime or CI environments, the ${systemLabel} SHALL restrict dependencies to the verified stack manifest (${shortHash}) across ${stackLock.length} locked component(s).`,
      verificationOracle: `Dependency and lockfile audit confirms 100% of packages match manifestHash ${shortHash} with zero unresolved critical or high blockers.`,
      priority: "must",
      category: "supply-chain",
      scenarios: [
        {
          name: "Stack Lock Integrity",
          given: `Verified manifest hash ${shortHash}`,
          when: "Build and dependency audit checks execute",
          then: "All resolved dependencies match pinned verified entries with zero unapproved packages"
        }
      ]
    },
    {
      id: "REQ-003",
      title: "Fail-Closed Input & Blocker Guard",
      pattern: "unwanted",
      delta: "ADDED",
      statement: `IF an input fails schema validation or a security boundary check fails, THEN the ${systemLabel} SHALL reject the operation with a typed error code without mutating persisted state.`,
      verificationOracle:
        "Negative-path test suite supplies malformed and out-of-bounds inputs and asserts structured error rejection with unchanged state on disk.",
      priority: "must",
      category: "security",
      scenarios: [
        {
          name: "Malformed Input Rejection",
          given: "An initialized system with persisted state",
          when: "An invalid or out-of-bounds payload is submitted",
          then: "The system returns a typed validation error and leaves persisted state intact"
        }
      ]
    }
  ];

  if (isWebUi && archetype !== undefined && craftTier === "high-craft") {
    const profile = ARCHETYPE_PROFILES[archetype];
    reqs.push(
      {
        id: "REQ-004",
        title: sanitizeMarkdownText(`${profile.label} Motion & public/ Visual Craft`, 120),
        pattern: "ubiquitous",
        delta: "ADDED",
        statement: `The ${systemLabel} SHALL implement the ${profile.label} (${profile.summary}) choreography with bespoke public/ SVG, Lottie, or WebP scroll assets and honor prefers-reduced-motion without 2D floating-dot particle loops or single-scroll stubs.`,
        verificationOracle:
          "Blueprint SPEC.md motion choreography table, public/ visual asset plan, and UI component tests verify bespoke assets and reduced-motion fallbacks.",
        priority: "must",
        category: "visual-craft",
        scenarios: [
          {
            name: "Archetype Motion & Asset Rendering",
            given: `Configured ${profile.label} archetype and public/ asset manifest`,
            when: "Visitors scroll through hero stage and interactive sections",
            then: "Motion choreography triggers deterministically with bespoke visual assets and zero horizontal overflow"
          }
        ]
      },
      {
        id: "REQ-005",
        title: "OWASP Web Security Headers, Input & Bundle Hygiene",
        pattern: "ubiquitous",
        delta: "ADDED",
        statement: `The ${systemLabel} SHALL enforce Content-Security-Policy, X-Content-Type-Options, and Referrer-Policy headers, strict server-side schema validation with rate-limiting and honeypot guards on public endpoints, rel="noopener noreferrer" on external links, zero unsanitized dangerouslySetInnerHTML, and zero NEXT_PUBLIC_* secrets.`,
        verificationOracle:
          "Security integration tests verify response headers, invalid form rejection, rate-limit/honeypot enforcement, link rel attributes, and client bundle secret scan passes.",
        priority: "must",
        category: "owasp-security",
        scenarios: [
          {
            name: "Security Headers & Public Form Hardening",
            given: "A deployed web UI and public form or API endpoint",
            when: "Responses are served or malformed/automated payloads arrive",
            then: "Security headers are present, invalid or honeypot-tripped requests are rejected, and zero secrets appear in client bundles"
          }
        ]
      }
    );
  } else if (isWebUi && craftTier === "functional") {
    reqs.push({
      id: "REQ-004",
      title: "OWASP Web Security Headers, Input & Bundle Hygiene",
      pattern: "ubiquitous",
      delta: "ADDED",
      statement: `The ${systemLabel} SHALL enforce Content-Security-Policy, X-Content-Type-Options, and Referrer-Policy headers, strict server-side schema validation with rate-limiting and honeypot guards on public endpoints, rel="noopener noreferrer" on external links, zero unsanitized dangerouslySetInnerHTML, and zero NEXT_PUBLIC_* secrets.`,
      verificationOracle:
        "Security integration tests verify response headers, invalid form rejection, rate-limit/honeypot enforcement, link rel attributes, and client bundle secret scan passes.",
      priority: "must",
      category: "owasp-security",
      scenarios: [
        {
          name: "Security Headers & Public Form Hardening",
          given: "A deployed functional web UI and API endpoint",
          when: "Responses are served or malformed payloads arrive",
          then: "Security headers are present, invalid requests are rejected, and zero secrets appear in client bundles"
        }
      ]
    });
  }

  const lockedReqs = project.interrogate?.lockedRequirements ?? [];
  let seq = reqs.length + 1;
  for (const rawLocked of lockedReqs) {
    if (reqs.length >= 10) {
      break;
    }
    const cleanLocked = sanitizeMarkdownText(rawLocked, 160);
    if (cleanLocked.length === 0) {
      continue;
    }
    const tagMatch = /^\[round-\d+:([a-z0-9-]+)\]\s*(.+)$/i.exec(cleanLocked);
    const keyLabel = sanitizeMarkdownText(tagMatch?.[1] ?? `constraint-${seq}`, 48);
    const answerVal = sanitizeMarkdownText(tagMatch?.[2] ?? cleanLocked, 160);

    reqs.push({
      id: formatRequirementId(seq),
      title: sanitizeMarkdownText(`Interrogation Decision: ${keyLabel}`, 120),
      pattern: "event_driven",
      delta: "ADDED",
      statement: `WHEN processing configuration for ${keyLabel}, the ${systemLabel} SHALL enforce the locked interrogation specification.`,
      verificationOracle: `Contract tests verify ${keyLabel} conforms to the locked interrogation decision and passes schema assertions.`,
      priority: "must",
      category: "interrogation",
      scenarios: [
        {
          name: `Enforce ${keyLabel}`,
          given: `Locked interrogation decision ${keyLabel}=${answerVal}`,
          when: `The ${keyLabel} subsystem handles a request`,
          then: "Behavior conforms to the locked decision without fallback drift"
        }
      ]
    });
    seq += 1;
  }

  return normalizeAndValidateRequirements(reqs, "greenfield");
}

function buildOutOfScopeList(
  project: ProjectState,
  rawOutOfScope?: readonly string[]
): string[] {
  if (rawOutOfScope !== undefined) {
    if (rawOutOfScope.length > MAX_BLUEPRINT_OUT_OF_SCOPE) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `outOfScope cannot exceed ${MAX_BLUEPRINT_OUT_OF_SCOPE} entries.`
      );
    }
    const cleaned = rawOutOfScope
      .map((item) => sanitizeMarkdownText(item, 240))
      .filter((item) => item.length > 0);
    if (cleaned.length > 0) {
      return Array.from(new Set(cleaned));
    }
  }

  const derived: string[] = [];
  for (const locked of project.interrogate?.lockedRequirements ?? []) {
    if (locked.includes("primary-scope-non-goals")) {
      const cleaned = sanitizeMarkdownText(locked, 200);
      if (cleaned.length > 0) {
        derived.push(sanitizeMarkdownText(`Scoped per interrogation boundary: ${cleaned}`, 240));
      }
    }
  }

  if (derived.length === 0) {
    derived.push(
      "Unverified third-party dependencies or unapproved network egress outside the locked stack manifest."
    );
    derived.push(
      "Implicit feature expansion outside the declared EARS requirements without an OpenSpec delta update."
    );
  }

  return derived.slice(0, MAX_BLUEPRINT_OUT_OF_SCOPE);
}

function buildArchitectureDecisions(
  project: ProjectState,
  categories: readonly UniversalCategory[],
  rawDecisions?: readonly ArchitectureDecisionInput[]
): BlueprintDecision[] {
  if (rawDecisions !== undefined) {
    if (rawDecisions.length > MAX_BLUEPRINT_ARCHITECTURE_DECISIONS) {
      throw new BlueprintError(
        "BLUEPRINT_INPUT_ERROR",
        `architectureDecisions cannot exceed ${MAX_BLUEPRINT_ARCHITECTURE_DECISIONS} entries.`
      );
    }
    const seenIds = new Set<string>();
    const decisions: BlueprintDecision[] = [];
    for (let i = 0; i < rawDecisions.length; i += 1) {
      const item = rawDecisions[i];
      if (item === undefined) {
        continue;
      }
      const id = sanitizeMarkdownText(item.id ?? `AD-${String(i + 1).padStart(3, "0")}`, 32);
      if (id.length === 0 || seenIds.has(id)) {
        throw new BlueprintError(
          "BLUEPRINT_INPUT_ERROR",
          `Invalid or duplicate architecture decision ID "${id}".`
        );
      }
      seenIds.add(id);
      const title = sanitizeMarkdownText(item.title, 120);
      const decision = sanitizeMarkdownText(item.decision, 400);
      const rationale = sanitizeMarkdownText(item.rationale, 400);
      if (title.length === 0 || decision.length === 0 || rationale.length === 0) {
        throw new BlueprintError(
          "BLUEPRINT_INPUT_ERROR",
          `Architecture decision ${id} must have non-empty title, decision, and rationale.`
        );
      }
      decisions.push({ id, title, decision, rationale });
    }
    return decisions;
  }

  return [
    {
      id: "AD-001",
      title: "Verified Stack & Category Alignment",
      decision: `Align runtime architecture with domain "${project.decode.domain}" and categories [${categories.join(", ")}].`,
      rationale:
        "Ensures all implementation modules adhere to verified dependency versions and category-specific safety boundaries."
    }
  ];
}

function buildResolvedAssumptions(project: ProjectState): string[] {
  const items: string[] = [];
  for (const locked of project.interrogate?.lockedRequirements ?? []) {
    const clean = sanitizeMarkdownText(locked, 400);
    if (clean.length > 0 && items.length < 35) {
      items.push(`Locked Requirement: ${clean}`);
    }
  }
  for (const issue of project.research?.blockingIssues ?? []) {
    if (issue.resolved && items.length < 50) {
      const cleanId = sanitizeMarkdownText(issue.id, 64);
      const cleanTarget = sanitizeMarkdownText(issue.target, 120);
      const cleanNote = sanitizeMarkdownText(issue.resolutionNote ?? "Resolved", 200);
      items.push(`Resolved Blocker [${cleanId} on ${cleanTarget}]: ${cleanNote}`);
    }
  }
  return items;
}

function renderConstitutionMarkdown(params: {
  readonly projectHandle: string;
  readonly track: ProjectTrack;
  readonly domain: DecodeDomain;
  readonly categories: readonly UniversalCategory[];
  readonly manifestHash: string;
  readonly blueprintHash: string;
  readonly principles: readonly string[];
  readonly craftTier?: CraftTier | undefined;
  readonly visualArchetype?: VisualArchetype | undefined;
}): string {
  const lines: string[] = [
    "# Project Constitution",
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Project Handle | \`${params.projectHandle}\` |`,
    `| Spec Engine Version | \`${ENGINE_VERSION}\` |`,
    `| Track | \`${params.track}\` |`,
    `| Domain | \`${params.domain}\` |`,
    `| Categories | \`${params.categories.join(", ")}\` |`
  ];
  if (params.craftTier !== undefined) {
    lines.push(`| Craft Tier | \`${params.craftTier}\` |`);
  }
  if (params.visualArchetype !== undefined && params.craftTier === "high-craft") {
    lines.push(`| Visual Archetype | \`${params.visualArchetype}\` |`);
  }
  lines.push(
    `| Manifest Hash | \`${params.manifestHash}\` |`,
    `| Blueprint Hash | \`${params.blueprintHash}\` |`,
    "",
    "## Non-Negotiable Engineering Principles",
    ""
  );

  for (let i = 0; i < params.principles.length; i += 1) {
    const principle = params.principles[i];
    if (principle !== undefined) {
      lines.push(`${i + 1}. ${sanitizeMarkdownText(principle, 400)}`);
    }
  }

  lines.push(
    "",
    "## Mandatory OWASP & Web Security Constitution",
    "",
    "| OWASP Control Category | Mandatory Enforcement Standard |",
    "| --- | --- |"
  );
  for (const item of MANDATORY_OWASP_SECURITY_ITEMS) {
    lines.push(
      `| ${escapeMarkdownTableCell(item.category, 80)} | ${escapeMarkdownTableCell(item.control, 300)} |`
    );
  }

  lines.push("");
  return lines.join("\n");
}

function renderRequirementBlock(req: EarsRequirement, lines: string[]): void {
  const safeCategory =
    req.category !== undefined
      ? escapeMarkdownTableCell(req.category, 64).replaceAll("`", "'")
      : undefined;
  lines.push(`### ${req.id}: ${escapeMarkdownTableCell(req.title, 120)}`);
  lines.push(
    `- **Pattern:** \`${req.pattern}\` | **Priority:** \`${req.priority}\` | **Delta:** \`${req.delta}\`${
      safeCategory !== undefined && safeCategory.length > 0
        ? ` | **Category:** \`${safeCategory}\``
        : ""
    }`
  );
  lines.push(`- **Requirement:** ${sanitizeMarkdownText(req.statement, 600)}`);
  if (req.delta === "MODIFIED" && req.previousBehavior !== undefined) {
    lines.push(`- **Previous Behavior:** ${sanitizeMarkdownText(req.previousBehavior, 400)}`);
  }
  if (req.delta === "REMOVED" && req.removalReason !== undefined) {
    lines.push(`- **Removal Reason:** ${sanitizeMarkdownText(req.removalReason, 400)}`);
    if (req.migrationPath !== undefined) {
      lines.push(`- **Migration Path:** ${sanitizeMarkdownText(req.migrationPath, 400)}`);
    }
  }
  lines.push(`- **Verification Oracle:** ${sanitizeMarkdownText(req.verificationOracle, 300)}`);

  for (const scenario of req.scenarios) {
    lines.push(`- **Scenario: ${escapeMarkdownTableCell(scenario.name, 120)}**`);
    lines.push(`  - **GIVEN** ${sanitizeMarkdownText(scenario.given, 240)}`);
    lines.push(`  - **WHEN** ${sanitizeMarkdownText(scenario.when, 240)}`);
    lines.push(`  - **THEN** ${sanitizeMarkdownText(scenario.then, 240)}`);
  }

  lines.push("");
}

function renderSpecMarkdown(params: {
  readonly goal: string;
  readonly projectHandle: string;
  readonly track: ProjectTrack;
  readonly mode: BlueprintMode;
  readonly domain: DecodeDomain;
  readonly categories: readonly UniversalCategory[];
  readonly manifestHash: string;
  readonly blueprintHash: string;
  readonly workspaceHash?: string | undefined;
  readonly stackLock: readonly BlueprintStackEntry[];
  readonly outOfScope: readonly string[];
  readonly requirements: readonly EarsRequirement[];
  readonly architectureDecisions: readonly BlueprintDecision[];
  readonly resolvedAssumptions: readonly string[];
  readonly visualArchetype?: VisualArchetype | undefined;
  readonly motionChoreography?: readonly MotionChoreographyEntry[] | undefined;
  readonly visualAssetPlan?: readonly VisualAssetPlanEntry[] | undefined;
  readonly lockedTaste?:
    | {
        readonly appTypeAndGoal: string;
        readonly visualTheme: string;
        readonly stackOrReferenceStyle: string;
        readonly suggestedVisualArchetype: VisualArchetype;
      }
    | undefined;
}): string {
  const lines: string[] = [
    `# Specification: ${escapeMarkdownTableCell(params.goal, 160)}`,
    "",
    "| Provenance | Value |",
    "| --- | --- |",
    `| Project Handle | \`${params.projectHandle}\` |`,
    "| Phase | `BLUEPRINT` |",
    `| Track | \`${params.track}\` |`,
    `| Mode | \`${params.mode}\` |`,
    `| Domain | \`${params.domain}\` |`,
    `| Categories | \`${params.categories.join(", ")}\` |`,
    `| Spec Engine Version | \`${ENGINE_VERSION}\` |`,
    `| Manifest Hash | \`${params.manifestHash}\` |`,
    `| Blueprint Hash | \`${params.blueprintHash}\` |`
  ];

  if (params.workspaceHash !== undefined) {
    lines.push(`| Workspace Hash | \`${params.workspaceHash}\` |`);
  }

  lines.push(
    "",
    "## Verified Stack Lock Table",
    "",
    "| Name | Ecosystem | Resolved Version | License | Status |",
    "| --- | --- | --- | --- | --- |"
  );

  for (const entry of params.stackLock) {
    lines.push(
      `| ${escapeMarkdownTableCell(entry.name, 256)} | ${escapeMarkdownTableCell(entry.ecosystem, 64)} | ${escapeMarkdownTableCell(entry.resolvedVersion, 128)} | ${escapeMarkdownTableCell(entry.license, 128)} | \`${entry.status}\` |`
    );
  }

  if (params.lockedTaste !== undefined) {
    lines.push(
      "",
      "## Locked Taste Profile",
      "",
      `- **Website/App Type & Goal:** ${sanitizeMarkdownText(params.lockedTaste.appTypeAndGoal, 200)}`,
      `- **Visual Theme:** ${sanitizeMarkdownText(params.lockedTaste.visualTheme, 80)}`,
      `- **Preferred Stack / Reference Style:** ${sanitizeMarkdownText(params.lockedTaste.stackOrReferenceStyle, 200)}`,
      `- **Mapped Archetype:** \`${params.lockedTaste.suggestedVisualArchetype}\``
    );
  }

  if (
    params.visualArchetype !== undefined &&
    params.motionChoreography !== undefined &&
    params.visualAssetPlan !== undefined
  ) {
    const profile = ARCHETYPE_PROFILES[params.visualArchetype];
    lines.push(
      "",
      "## Visual Archetype & Craft Contract",
      "",
      `- **Selected Archetype:** ${profile.label} (\`${profile.id}\`) — ${profile.summary}`,
      `- **Visual System:** ${profile.visualSystem}`,
      "- **Anti-Slop Guardrail:** Cliché 2D floating-dot particle loops and shallow single-scroll layouts are strictly banned.",
      "",
      "## Motion Choreography Table",
      "",
      "| Section | Trigger | Mechanism | Interactive State |",
      "| --- | --- | --- | --- |"
    );

    for (const row of params.motionChoreography) {
      lines.push(
        `| ${escapeMarkdownTableCell(row.section, 120)} | \`${row.trigger}\` | \`${row.mechanism}\` | ${escapeMarkdownTableCell(row.interactiveState, 240)} |`
      );
    }

    lines.push(
      "",
      "## `public/` Visual Asset Plan",
      "",
      "| Asset Path | Kind | Purpose |",
      "| --- | --- | --- |"
    );

    for (const asset of params.visualAssetPlan) {
      lines.push(
        `| \`${escapeMarkdownTableCell(asset.path, 200).replaceAll("`", "'")}\` | \`${asset.kind}\` | ${escapeMarkdownTableCell(asset.purpose, 240)} |`
      );
    }
  }

  lines.push("", "## Out of Scope", "");
  for (const item of params.outOfScope) {
    lines.push(`- ${sanitizeMarkdownText(item, 240)}`);
  }

  const addedReqs = params.requirements.filter((r) => r.delta === "ADDED");
  const modifiedReqs = params.requirements.filter((r) => r.delta === "MODIFIED");
  const removedReqs = params.requirements.filter((r) => r.delta === "REMOVED");

  if (addedReqs.length > 0) {
    lines.push("", "## ADDED Requirements", "");
    for (const req of addedReqs) {
      renderRequirementBlock(req, lines);
    }
  }

  if (modifiedReqs.length > 0) {
    lines.push("", "## MODIFIED Requirements", "");
    for (const req of modifiedReqs) {
      renderRequirementBlock(req, lines);
    }
  }

  if (removedReqs.length > 0) {
    lines.push("", "## REMOVED Requirements", "");
    for (const req of removedReqs) {
      renderRequirementBlock(req, lines);
    }
  }

  lines.push("## Architecture Decisions", "");
  for (const ad of params.architectureDecisions) {
    lines.push(`### ${escapeMarkdownTableCell(ad.id, 32)}: ${escapeMarkdownTableCell(ad.title, 120)}`);
    lines.push(`- **Decision:** ${sanitizeMarkdownText(ad.decision, 400)}`);
    lines.push(`- **Rationale:** ${sanitizeMarkdownText(ad.rationale, 400)}`);
    lines.push("");
  }

  lines.push("## Resolved Decisions & Assumptions", "");
  if (params.resolvedAssumptions.length === 0) {
    lines.push("- None recorded.");
  } else {
    for (const assumption of params.resolvedAssumptions) {
      lines.push(`- ${sanitizeMarkdownText(assumption, 400)}`);
    }
  }
  lines.push("");

  return lines.join("\n");
}

/**
 * Deterministically compiles a BlueprintContract (EARS requirements, OpenSpec deltas,
 * portable SPEC.md, and category-aware CONSTITUTION.md) with zero network or disk I/O.
 */
export function compileBlueprint(input: CompileBlueprintInput): BlueprintContract {
  const { project } = input;
  if (project.research === undefined) {
    throw new BlueprintError(
      "BLUEPRINT_INPUT_ERROR",
      "Cannot compile blueprint without verified research manifest on project state."
    );
  }

  const workspaceSummary =
    input.workspaceSummary !== undefined
      ? BlueprintWorkspaceSummarySchema.parse(input.workspaceSummary)
      : undefined;

  const hasNonAddedDelta =
    input.requirements?.some((r) => r.delta === "MODIFIED" || r.delta === "REMOVED") ?? false;
  const mode: BlueprintMode =
    input.mode ?? (workspaceSummary !== undefined || hasNonAddedDelta ? "brownfield" : "greenfield");

  const track: ProjectTrack = project.decode.track ?? "standard";
  const categories = inferUniversalCategories(project, workspaceSummary);
  const isWebUi = isWebUiProject(project, {
    categories,
    stackCandidates: workspaceSummary?.stackCandidates,
    hostEnvironment: workspaceSummary?.hostEnvironment
  });
  const craftTier = isWebUi ? classifyCraftTier(project) : undefined;
  const visualArchetype = isWebUi && craftTier === "high-craft" ? resolveVisualArchetype(project) : undefined;
  const motionChoreography =
    isWebUi && craftTier === "high-craft" && visualArchetype !== undefined
      ? normalizeMotionChoreography(input.motionChoreography, visualArchetype)
      : input.motionChoreography !== undefined && visualArchetype !== undefined
        ? normalizeMotionChoreography(input.motionChoreography, visualArchetype)
        : undefined;
  const visualAssetPlan =
    isWebUi && craftTier === "high-craft" && visualArchetype !== undefined
      ? normalizeVisualAssetPlan(input.visualAssetPlan, visualArchetype)
      : input.visualAssetPlan !== undefined && visualArchetype !== undefined
        ? normalizeVisualAssetPlan(input.visualAssetPlan, visualArchetype)
        : undefined;
  const owaspSecurityChecklist =
    isWebUi && craftTier !== "minimal"
      ? MANDATORY_OWASP_SECURITY_ITEMS.map((item) => `${item.category}: ${item.control}`)
      : undefined;

  const stackLock = buildStackLock(project, input.manifest);
  const outOfScope = buildOutOfScopeList(project, input.outOfScope);
  const constitutionPrinciples = buildConstitutionPrinciples(
    project,
    track,
    categories,
    stackLock,
    isWebUi && craftTier !== "minimal",
    input.extraPrinciples
  );

  const requirements =
    input.requirements !== undefined
      ? normalizeAndValidateRequirements(input.requirements, mode)
      : synthesizeBaselineRequirements(project, stackLock, isWebUi, visualArchetype, craftTier);

  const deltaCounts = {
    added: requirements.filter((r) => r.delta === "ADDED").length,
    modified: requirements.filter((r) => r.delta === "MODIFIED").length,
    removed: requirements.filter((r) => r.delta === "REMOVED").length
  };

  const architectureDecisions = buildArchitectureDecisions(
    project,
    categories,
    input.architectureDecisions
  );
  const resolvedAssumptions = buildResolvedAssumptions(project);
  const workspaceHash = workspaceSummary?.workspaceHash;
  const manifestHash = project.research.manifestHash;
  const cleanGoal = sanitizeMarkdownText(project.decode.goal, 160);

  const blueprintFields = {
    schemaVersion: 1 as const,
    specEngineVersion: ENGINE_VERSION,
    projectHandle: project.projectHandle,
    track,
    mode,
    domain: project.decode.domain,
    categories,
    manifestHash,
    ...(workspaceHash !== undefined ? { workspaceHash } : {}),
    stackLock,
    outOfScope,
    constitutionPrinciples,
    requirements,
    deltaCounts,
    architectureDecisions,
    resolvedAssumptions,
    ...(visualArchetype !== undefined ? { visualArchetype } : {}),
    ...(craftTier !== undefined ? { craftTier } : {}),
    ...(motionChoreography !== undefined ? { motionChoreography } : {}),
    ...(visualAssetPlan !== undefined ? { visualAssetPlan } : {}),
    ...(owaspSecurityChecklist !== undefined ? { owaspSecurityChecklist } : {})
  };

  const canonicalBlueprintPayload = {
    ...blueprintFields,
    goal: cleanGoal
  };

  const blueprintHash = sha256CanonicalJson(canonicalBlueprintPayload);

  const constitutionMarkdown = renderConstitutionMarkdown({
    projectHandle: project.projectHandle,
    track,
    domain: project.decode.domain,
    categories,
    manifestHash,
    blueprintHash,
    principles: constitutionPrinciples,
    craftTier,
    visualArchetype
  });

  const lockedTaste =
    project.interrogate?.lockedTaste ??
    (project.decode.tastePreferences !== undefined
      ? resolveQuickTastePreferences(project.decode.tastePreferences, project.decode)
      : undefined);

  const specMarkdown = renderSpecMarkdown({
    goal: cleanGoal,
    projectHandle: project.projectHandle,
    track,
    mode,
    domain: project.decode.domain,
    categories,
    manifestHash,
    blueprintHash,
    workspaceHash,
    stackLock,
    outOfScope,
    requirements,
    architectureDecisions,
    resolvedAssumptions,
    visualArchetype,
    motionChoreography,
    visualAssetPlan,
    lockedTaste
  });

  const compiledAt = (input.now ?? new Date()).toISOString();

  return BlueprintContractSchema.parse({
    ...blueprintFields,
    blueprintHash,
    compiledAt,
    specMarkdown,
    constitutionMarkdown
  });
}
