import { isAbortError, sanitizeExternalText } from "../core/sanitize.js";
import { normalizeCustomDocsHosts } from "./contract-spec.js";
import {
  DEFAULT_DOCS_HOSTS,
  HttpClientError,
  validateTargetUrl,
  type HardenedHttpClient,
} from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

const DOCS_SUPPORTED_ECOSYSTEMS = new Set([
  "docs",
  "documentation",
  "llms_txt",
  "llms-txt",
]);

export const CURATED_DOCS_URLS: Readonly<Record<string, string>> = {
  cloudflare: "https://developers.cloudflare.com/llms.txt",
  "cloudflare-workers": "https://developers.cloudflare.com/workers/llms.txt",
  mcp: "https://modelcontextprotocol.io/llms.txt",
  modelcontextprotocol: "https://modelcontextprotocol.io/llms.txt",
  zod: "https://zod.dev/llms.txt",
  llmstxt: "https://llmstxt.org/llms.txt",
  vitest: "https://vitest.dev/llms.txt",
  anthropic: "https://docs.anthropic.com/llms.txt",
  fabric: "https://docs.fabricmc.net/llms.txt",
};

const MAX_SECTIONS = 25;
const MAX_TOTAL_LINKS = 100;
const MAX_MATCHED_LINKS = 25;
const MAX_TITLE_LENGTH = 160;
const MAX_SUMMARY_LENGTH = 400;
const MAX_SECTION_NAME_LENGTH = 140;
const MAX_LINK_TITLE_LENGTH = 140;
const MAX_LINK_URL_LENGTH = 300;
const MAX_LINK_DESCRIPTION_LENGTH = 240;

const SECTION_HEADING_REGEX = /^(#{2,3})\s+(.+)$/;

interface ExtractedMarkdownLink {
  readonly title: string;
  readonly href: string;
  readonly description?: string | undefined;
}

function extractMarkdownListLink(line: string): ExtractedMarkdownLink | undefined {
  const len = line.length;
  let pos = 0;

  while (pos < len && (line[pos] === " " || line[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= len || (line[pos] !== "-" && line[pos] !== "*")) {
    return undefined;
  }
  pos += 1;

  if (pos >= len || (line[pos] !== " " && line[pos] !== "\t")) {
    return undefined;
  }
  while (pos < len && (line[pos] === " " || line[pos] === "\t")) {
    pos += 1;
  }

  if (pos >= len || line[pos] !== "[") {
    return undefined;
  }
  const titleStart = pos + 1;
  const titleEnd = line.indexOf("]", titleStart);
  if (titleEnd === -1 || titleEnd === titleStart) {
    return undefined;
  }
  const title = line.slice(titleStart, titleEnd);

  if (titleEnd + 1 >= len || line[titleEnd + 1] !== "(") {
    return undefined;
  }
  const destStart = titleEnd + 2;
  if (destStart >= len) {
    return undefined;
  }

  let href = "";
  let closeParenIdx = -1;

  if (line[destStart] === "<") {
    const gtIdx = line.indexOf(">", destStart + 1);
    if (gtIdx === -1 || gtIdx + 1 >= len || line[gtIdx + 1] !== ")") {
      return undefined;
    }
    href = line.slice(destStart + 1, gtIdx).trim();
    if (href === "" || /[\s<>]/.test(href)) {
      return undefined;
    }
    closeParenIdx = gtIdx + 1;
  } else {
    let parenDepth = 0;
    for (let i = destStart; i < len; i += 1) {
      const ch = line[i];
      if (ch === "(") {
        parenDepth += 1;
      } else if (ch === ")") {
        if (parenDepth === 0) {
          closeParenIdx = i;
          break;
        }
        parenDepth -= 1;
      } else if (ch === " " || ch === "\t") {
        return undefined;
      }
    }
    if (closeParenIdx === -1 || closeParenIdx === destStart) {
      return undefined;
    }
    href = line.slice(destStart, closeParenIdx);
  }

  const rest = line.slice(closeParenIdx + 1).trim();
  if (rest === "") {
    return { title, href };
  }
  if (!rest.startsWith(":")) {
    return undefined;
  }
  return {
    title,
    href,
    description: rest.slice(1).trim(),
  };
}

export class LlmsTxtParseError extends Error {
  public readonly code = "LLMS_TXT_PARSE_ERROR";

  public constructor(message: string) {
    super(message);
    this.name = "LlmsTxtParseError";
  }
}

export interface LlmsTxtLink {
  readonly title: string;
  readonly url: string;
  readonly description?: string | undefined;
  readonly sameOrigin: boolean;
}

export interface LlmsTxtSection {
  readonly name: string;
  readonly isOptional: boolean;
  readonly links: readonly LlmsTxtLink[];
}

export interface ParsedLlmsTxt {
  readonly title: string;
  readonly summary?: string | undefined;
  readonly baseUrl?: string | undefined;
  readonly sections: readonly LlmsTxtSection[];
  readonly linkCount: number;
  readonly truncated: boolean;
}

export interface DocsLlmsTxtData extends ParsedLlmsTxt {
  readonly sourceUrl: string;
  readonly matchedLinks?: readonly LlmsTxtLink[] | undefined;
}

function isDocsEcosystem(ecosystem: string): boolean {
  return DOCS_SUPPORTED_ECOSYSTEMS.has(ecosystem.trim().toLowerCase());
}

function parseSameOriginBaseUrl(rawCandidate: string, sourceOrigin: string): URL | undefined {
  const trimmed = rawCandidate.trim();
  if (trimmed === "") {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.protocol !== "https:" ||
      (parsed.port !== "" && parsed.port !== "443") ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.origin !== sourceOrigin
    ) {
      return undefined;
    }
    return parsed;
  } catch {
    return undefined;
  }
}

function resolveHttpsLink(rawHref: string, baseUrl: URL): URL | undefined {
  const trimmed = rawHref.trim();
  if (trimmed === "" || trimmed.startsWith("//")) {
    return undefined;
  }
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (
      resolved.protocol !== "https:" ||
      resolved.username !== "" ||
      resolved.password !== ""
    ) {
      return undefined;
    }
    return resolved;
  } catch {
    return undefined;
  }
}

/**
 * Deterministically parses an llmstxt.org v2.1 document, enforcing strict F-01
 * sanitization, same-origin Base URL validation, image-exfiltration blocking,
 * and context-safety bounds.
 */
export function parseLlmsTxt(rawText: string, sourceUrl: string): ParsedLlmsTxt {
  let sourceParsed: URL;
  try {
    sourceParsed = new URL(sourceUrl);
  } catch (err) {
    throw new LlmsTxtParseError(
      `Invalid source URL for llms.txt: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const normalized = rawText.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");

  let title: string | undefined;
  const summaryLines: string[] = [];
  let collectingSummary = false;
  let validatedBaseUrl: URL | undefined;

  interface MutableSection {
    readonly name: string;
    readonly isOptional: boolean;
    readonly links: LlmsTxtLink[];
  }

  const sections: MutableSection[] = [];
  let currentSection: MutableSection | undefined;
  let totalLinks = 0;
  let truncated = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();

    if (title === undefined) {
      if (line.startsWith("# ") && !line.startsWith("## ")) {
        const candidateTitle = sanitizeExternalText(line.slice(2), MAX_TITLE_LENGTH);
        if (candidateTitle.length > 0) {
          title = candidateTitle;
        }
        continue;
      }
      if (/^base\s+url\s*:/i.test(line)) {
        const rawBase = line.slice(line.indexOf(":") + 1);
        const parsedBase = parseSameOriginBaseUrl(rawBase, sourceParsed.origin);
        if (parsedBase !== undefined) {
          validatedBaseUrl = parsedBase;
        }
      }
      continue;
    }

    if (currentSection === undefined && /^base\s+url\s*:/i.test(line)) {
      collectingSummary = false;
      const rawBase = line.slice(line.indexOf(":") + 1);
      const parsedBase = parseSameOriginBaseUrl(rawBase, sourceParsed.origin);
      if (parsedBase !== undefined) {
        validatedBaseUrl = parsedBase;
      }
      continue;
    }

    const headingMatch = SECTION_HEADING_REGEX.exec(line);
    if (headingMatch !== null) {
      collectingSummary = false;
      const sectionName = sanitizeExternalText(headingMatch[2] ?? "", MAX_SECTION_NAME_LENGTH);
      if (sectionName.length === 0) {
        continue;
      }
      if (sections.length >= MAX_SECTIONS) {
        truncated = true;
        currentSection = undefined;
        continue;
      }
      const nextSection: MutableSection = {
        name: sectionName,
        isOptional: sectionName.toLowerCase() === "optional",
        links: [],
      };
      sections.push(nextSection);
      currentSection = nextSection;
      continue;
    }

    if (currentSection === undefined) {
      if (line.startsWith(">")) {
        collectingSummary = true;
        const quoteText = line.replace(/^>\s?/, "").trim();
        if (quoteText.length > 0) {
          summaryLines.push(quoteText);
        }
        continue;
      }
      if (collectingSummary && line === "") {
        collectingSummary = false;
        continue;
      }
    }

    if (line.startsWith("![")) {
      continue;
    }

    const extracted = extractMarkdownListLink(line);
    if (extracted === undefined) {
      continue;
    }

    const rawLinkTitle = extracted.title;
    const rawHref = extracted.href;
    const rawDesc = extracted.description;

    if (rawLinkTitle.includes("![") || rawHref.startsWith("!")) {
      continue;
    }

    const resolvedUrl = resolveHttpsLink(rawHref, validatedBaseUrl ?? sourceParsed);
    if (resolvedUrl === undefined) {
      continue;
    }

    const safeLinkTitle = sanitizeExternalText(rawLinkTitle, MAX_LINK_TITLE_LENGTH);
    const safeUrl = sanitizeExternalText(resolvedUrl.toString(), MAX_LINK_URL_LENGTH);
    if (safeLinkTitle.length === 0 || safeUrl.length === 0) {
      continue;
    }

    if (totalLinks >= MAX_TOTAL_LINKS) {
      truncated = true;
      continue;
    }

    if (currentSection === undefined) {
      if (sections.length >= MAX_SECTIONS) {
        truncated = true;
        continue;
      }
      const rootSection: MutableSection = {
        name: "Documentation",
        isOptional: false,
        links: [],
      };
      sections.push(rootSection);
      currentSection = rootSection;
    }

    const safeDescription =
      rawDesc !== undefined ? sanitizeExternalText(rawDesc, MAX_LINK_DESCRIPTION_LENGTH) : "";

    currentSection.links.push({
      title: safeLinkTitle,
      url: safeUrl,
      ...(safeDescription.length > 0 ? { description: safeDescription } : {}),
      sameOrigin: resolvedUrl.origin === sourceParsed.origin,
    });
    totalLinks += 1;
  }

  if (title === undefined) {
    throw new LlmsTxtParseError("llms.txt document is missing required '# Title' (H1) heading");
  }

  const safeSummary =
    summaryLines.length > 0
      ? sanitizeExternalText(summaryLines.join(" "), MAX_SUMMARY_LENGTH)
      : undefined;

  return {
    title,
    ...(safeSummary !== undefined && safeSummary.length > 0 ? { summary: safeSummary } : {}),
    ...(validatedBaseUrl !== undefined ? { baseUrl: validatedBaseUrl.toString() } : {}),
    sections,
    linkCount: totalLinks,
    truncated,
  };
}

type TargetResolution =
  | { readonly kind: "url"; readonly url: string }
  | { readonly kind: "not_applicable"; readonly reason: string };

function normalizeBareDocsHost(rawHost: string): string | undefined {
  if (
    rawHost === "" ||
    /\s/.test(rawHost) ||
    rawHost.includes("*") ||
    rawHost.includes("/") ||
    rawHost.includes("\\") ||
    rawHost.includes("?") ||
    rawHost.includes("#") ||
    rawHost.includes("@") ||
    rawHost.includes(":")
  ) {
    return undefined;
  }
  try {
    const parsed = new URL(`https://${rawHost}`);
    if (
      parsed.port !== "" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return undefined;
    }
    const normalized = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    return normalized === "" ? undefined : normalized;
  } catch {
    return undefined;
  }
}

function resolveDocsTarget(
  rawName: string,
  allowedHosts: ReadonlySet<string>,
): TargetResolution {
  const trimmed = rawName.trim();
  if (trimmed === "") {
    return { kind: "not_applicable", reason: "Documentation target name must not be empty" };
  }

  const aliasKey = trimmed.toLowerCase();
  const curatedUrl = CURATED_DOCS_URLS[aliasKey];
  if (curatedUrl !== undefined) {
    return { kind: "url", url: curatedUrl };
  }

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    const parsed = validateTargetUrl(trimmed, allowedHosts);
    if (!parsed.pathname.endsWith("/llms.txt")) {
      return {
        kind: "not_applicable",
        reason: `Explicit documentation URL path must end with "/llms.txt", received "${parsed.pathname}"`,
      };
    }
    return { kind: "url", url: parsed.toString() };
  }

  const bareHost = normalizeBareDocsHost(trimmed);
  if (bareHost !== undefined && allowedHosts.has(bareHost)) {
    return { kind: "url", url: `https://${bareHost}/llms.txt` };
  }

  return {
    kind: "not_applicable",
    reason: `Unrecognized documentation alias "${sanitizeExternalText(trimmed, 64)}"`,
  };
}

function filterMatchedLinks(
  parsed: ParsedLlmsTxt,
  topicToken: string | undefined,
): readonly LlmsTxtLink[] | undefined {
  if (topicToken === undefined) {
    return undefined;
  }
  const needle = topicToken.trim().toLowerCase();
  if (needle === "") {
    return undefined;
  }

  const matched: LlmsTxtLink[] = [];
  for (const section of parsed.sections) {
    for (const link of section.links) {
      const hayTitle = link.title.toLowerCase();
      const hayUrl = link.url.toLowerCase();
      const hayDesc = link.description?.toLowerCase() ?? "";
      if (hayTitle.includes(needle) || hayUrl.includes(needle) || hayDesc.includes(needle)) {
        matched.push(link);
        if (matched.length >= MAX_MATCHED_LINKS) {
          return matched;
        }
      }
    }
  }
  return matched;
}

function toDocsFailure(err: unknown): AdapterFinding<DocsLlmsTxtData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Documentation site does not publish llms.txt (HTTP 404)",
      };
    }
    if (err.code === "INVALID_CONTENT_TYPE") {
      return {
        status: "not_applicable",
        reason: err.message,
      };
    }
    return {
      status: "failed",
      errorCode: err.code,
      message: err.message,
    };
  }

  if (err instanceof LlmsTxtParseError) {
    return {
      status: "failed",
      errorCode: err.code,
      message: err.message,
    };
  }

  return {
    status: "failed",
    errorCode: "DOCS_FETCH_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export interface DocsLlmsTxtAdapterOptions {
  readonly extraAllowedHosts?: readonly string[] | undefined;
}

export class DocsLlmsTxtAdapter implements ResearchAdapter<DocsLlmsTxtData> {
  public readonly id = "docs-llms-txt";
  public readonly supportedEcosystems: readonly string[] = [
    "docs",
    "documentation",
    "llms_txt",
    "llms-txt",
  ];

  private readonly httpClient: HardenedHttpClient;
  private readonly allowedHosts: ReadonlySet<string>;

  public constructor(
    httpClient: HardenedHttpClient,
    options?: DocsLlmsTxtAdapterOptions,
  ) {
    this.httpClient = httpClient;
    const extraHosts =
      options?.extraAllowedHosts !== undefined
        ? normalizeCustomDocsHosts(options.extraAllowedHosts)
        : [];
    this.allowedHosts = new Set([...DEFAULT_DOCS_HOSTS, ...extraHosts]);
  }

  public supports(query: AdapterQuery): boolean {
    return isDocsEcosystem(query.ecosystem);
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<DocsLlmsTxtData>> {
    signal?.throwIfAborted();
    if (!this.supports(query)) {
      return {
        status: "not_applicable",
        reason: `Unsupported ecosystem "${query.ecosystem}" for docs-llms-txt adapter`,
      };
    }

    try {
      const target = resolveDocsTarget(query.name, this.allowedHosts);
      if (target.kind === "not_applicable") {
        return {
          status: "not_applicable",
          reason: target.reason,
        };
      }

      const rawText = await this.httpClient.getText(target.url, {
        signal,
        allowedHosts: this.allowedHosts,
      });
      const parsed = parseLlmsTxt(rawText, target.url);
      const matchedLinks = filterMatchedLinks(parsed, query.version);

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: target.url,
        data: {
          ...parsed,
          sourceUrl: target.url,
          ...(matchedLinks !== undefined ? { matchedLinks } : {}),
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toDocsFailure(err);
    }
  }
}
