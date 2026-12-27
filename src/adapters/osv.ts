import { z } from "zod";
import { isAbortError, sanitizeExternalList, sanitizeExternalText } from "../core/sanitize.js";
import { HttpClientError, type HardenedHttpClient } from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const OSV_QUERY_URL = "https://api.osv.dev/v1/query";
export const OSV_MAX_PAGES = 5;
export const OSV_MAX_VULNS = 200;

export type OsvEcosystem =
  | "npm"
  | "PyPI"
  | "Maven"
  | "crates.io"
  | "Go"
  | "NuGet"
  | "RubyGems"
  | "Pub"
  | "Packagist";

const OSV_ECOSYSTEM_MAP: Readonly<Record<string, OsvEcosystem>> = {
  npm: "npm",
  pypi: "PyPI",
  maven: "Maven",
  cargo: "crates.io",
  "crates.io": "crates.io",
  go: "Go",
  nuget: "NuGet",
  rubygems: "RubyGems",
  pub: "Pub",
  packagist: "Packagist",
};

const OsvSeveritySchema = z.object({
  type: z.string(),
  score: z.string(),
});

const OsvVulnerabilitySchema = z.object({
  id: z.string(),
  summary: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  severity: z.array(OsvSeveritySchema).optional(),
  modified: z.string().optional(),
});

const OsvQueryResponseSchema = z.object({
  vulns: z.array(OsvVulnerabilitySchema).optional(),
  next_page_token: z.string().optional(),
});

export interface OsvSeverity {
  readonly type: string;
  readonly score: string;
}

export interface OsvVulnerability {
  readonly id: string;
  readonly summary: string | undefined;
  readonly aliases: readonly string[];
  readonly severity: readonly OsvSeverity[];
  readonly modified: string | undefined;
}

export interface OsvData {
  readonly ecosystem: OsvEcosystem;
  readonly name: string;
  readonly version: string | undefined;
  readonly vulnerabilities: readonly OsvVulnerability[];
  readonly pagesFetched: number;
  readonly truncated: boolean;
}

export function normalizeOsvEcosystem(ecosystem: string): OsvEcosystem | undefined {
  const normalized = ecosystem.trim().toLowerCase();
  return OSV_ECOSYSTEM_MAP[normalized];
}

function toOsvFailure(err: unknown): AdapterFinding<OsvData> {
  if (err instanceof HttpClientError) {
    return {
      status: "failed",
      errorCode: err.code,
      message: err.message,
    };
  }
  return {
    status: "failed",
    errorCode: "OSV_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class OsvAdapter implements ResearchAdapter<OsvData> {
  public readonly id = "osv";
  public readonly supportedEcosystems: readonly string[] = [
    "npm",
    "pypi",
    "maven",
    "cargo",
    "go",
    "nuget",
    "rubygems",
    "pub",
    "packagist",
  ];

  private readonly httpClient: HardenedHttpClient;

  public constructor(httpClient: HardenedHttpClient) {
    this.httpClient = httpClient;
  }

  public supports(query: AdapterQuery): boolean {
    return normalizeOsvEcosystem(query.ecosystem) !== undefined && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<OsvData>> {
    signal?.throwIfAborted();

    const ecosystem = normalizeOsvEcosystem(query.ecosystem);
    const trimmedName = query.name.trim();
    if (ecosystem === undefined || trimmedName === "") {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by OSV`,
      };
    }

    const trimmedVersion = query.version?.trim();
    const version =
      trimmedVersion !== undefined && trimmedVersion.length > 0 ? trimmedVersion : undefined;
    const requestOptions = signal !== undefined ? { signal } : undefined;

    const deduped = new Map<string, OsvVulnerability>();
    let pageToken: string | undefined;
    let pagesFetched = 0;
    let truncated = false;

    try {
      while (pagesFetched < OSV_MAX_PAGES) {
        signal?.throwIfAborted();
        const body: {
          package: { name: string; ecosystem: OsvEcosystem };
          version?: string;
          page_token?: string;
        } = {
          package: {
            name: trimmedName,
            ecosystem,
          },
          ...(version !== undefined ? { version } : {}),
          ...(pageToken !== undefined ? { page_token: pageToken } : {}),
        };

        const response = await this.httpClient.postJson(
          OSV_QUERY_URL,
          body,
          OsvQueryResponseSchema,
          requestOptions,
        );
        pagesFetched += 1;

        for (const vuln of response.vulns ?? []) {
          const sanitizedId = sanitizeExternalText(vuln.id, 64);
          if (sanitizedId === "" || deduped.has(sanitizedId)) {
            continue;
          }
          if (deduped.size >= OSV_MAX_VULNS) {
            truncated = true;
            break;
          }
          const sanitizedSummary =
            vuln.summary !== undefined
              ? sanitizeExternalText(vuln.summary, 300) || undefined
              : undefined;
          const sanitizedModified =
            vuln.modified !== undefined
              ? sanitizeExternalText(vuln.modified, 64) || undefined
              : undefined;
          const sanitizedSeverity: OsvSeverity[] = (vuln.severity ?? []).slice(0, 10).map((s) => ({
            type: sanitizeExternalText(s.type, 64),
            score: sanitizeExternalText(s.score, 128),
          }));

          deduped.set(sanitizedId, {
            id: sanitizedId,
            summary: sanitizedSummary,
            aliases: sanitizeExternalList(vuln.aliases ?? [], 20, 64),
            severity: sanitizedSeverity,
            modified: sanitizedModified,
          });
        }

        if (truncated) {
          break;
        }

        const nextToken = response.next_page_token;
        if (nextToken !== undefined && nextToken.length > 0) {
          if (pagesFetched >= OSV_MAX_PAGES) {
            truncated = true;
            break;
          }
          pageToken = nextToken;
        } else {
          break;
        }
      }

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: OSV_QUERY_URL,
        data: {
          ecosystem,
          name: sanitizeExternalText(trimmedName, 256),
          version: version !== undefined ? sanitizeExternalText(version, 128) : undefined,
          vulnerabilities: Array.from(deduped.values()),
          pagesFetched,
          truncated,
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toOsvFailure(err);
    }
  }
}
