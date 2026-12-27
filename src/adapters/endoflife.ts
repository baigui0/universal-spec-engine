import { z } from "zod";
import { isAbortError, sanitizeExternalText } from "../core/sanitize.js";
import { HttpClientError, type HardenedHttpClient } from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const ENDOFLIFE_BASE_URL = "https://endoflife.date/api/v1/products";

const SUPPORTED_ECOSYSTEMS = new Set([
  "runtime",
  "database",
  "os",
  "framework",
  "language",
  "platform",
]);

const PRODUCT_SLUG_ALIASES: Readonly<Record<string, string>> = {
  node: "nodejs",
  "node.js": "nodejs",
  nodejs: "nodejs",
  postgres: "postgresql",
  postgresql: "postgresql",
  py: "python",
  python: "python",
  dotnet: "dotnet",
  ".net": "dotnet",
  jdk: "java",
  java: "java",
  golang: "go",
  go: "go",
  ruby: "ruby",
  php: "php",
  rust: "rust",
  nextjs: "nextjs",
  "next.js": "nextjs",
  k8s: "kubernetes",
  kubernetes: "kubernetes",
  mysql: "mysql",
  mariadb: "mariadb",
  redis: "redis",
  mongodb: "mongodb",
  ubuntu: "ubuntu",
  debian: "debian",
  alpine: "alpine",
};

const EndOfLifeLatestSchema = z.object({
  name: z.string(),
  date: z.string().nullable().optional(),
  link: z.string().nullable().optional(),
});

const EndOfLifeReleaseSchema = z.object({
  name: z.string(),
  label: z.string().nullable().optional(),
  releaseDate: z.string().nullable().optional(),
  isLts: z.boolean().optional(),
  ltsFrom: z.string().nullable().optional(),
  isEoas: z.boolean().optional(),
  eoasFrom: z.string().nullable().optional(),
  isEol: z.boolean().optional(),
  eolFrom: z.string().nullable().optional(),
  isMaintained: z.boolean().optional(),
  latest: EndOfLifeLatestSchema.nullable().optional(),
});

const EndOfLifeV1ResponseSchema = z.object({
  schema_version: z.string(),
  generated_at: z.string(),
  result: z.object({
    name: z.string(),
    label: z.string().nullable().optional(),
    releases: z.array(EndOfLifeReleaseSchema),
  }),
});

export interface EndOfLifeReleaseInfo {
  readonly name: string;
  readonly label: string | undefined;
  readonly releaseDate: string | undefined;
  readonly isLts: boolean | undefined;
  readonly isEoas: boolean | undefined;
  readonly eoasFrom: string | null | undefined;
  readonly isEol: boolean | undefined;
  readonly eolFrom: string | null | undefined;
  readonly isMaintained: boolean | undefined;
  readonly latestVersion: string | undefined;
  readonly latestDate: string | undefined;
}

export interface EndOfLifeData {
  readonly product: string;
  readonly label: string | undefined;
  readonly matchedRelease: EndOfLifeReleaseInfo | undefined;
  readonly latestMaintainedRelease: EndOfLifeReleaseInfo | undefined;
  readonly releases: readonly EndOfLifeReleaseInfo[];
}

export function normalizeEndOfLifeSlug(name: string): string {
  const normalized = name.trim().toLowerCase();
  return PRODUCT_SLUG_ALIASES[normalized] ?? normalized;
}

function sanitizeOptionalText(
  value: string | null | undefined,
  maxLength: number,
): string | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  const sanitized = sanitizeExternalText(value, maxLength);
  return sanitized.length > 0 ? sanitized : undefined;
}

function toReleaseInfo(raw: z.infer<typeof EndOfLifeReleaseSchema>): EndOfLifeReleaseInfo {
  return {
    name: sanitizeExternalText(raw.name, 128),
    label: sanitizeOptionalText(raw.label, 128),
    releaseDate: sanitizeOptionalText(raw.releaseDate, 128),
    isLts: raw.isLts,
    isEoas: raw.isEoas,
    eoasFrom: raw.eoasFrom === null ? null : sanitizeOptionalText(raw.eoasFrom, 128),
    isEol: raw.isEol,
    eolFrom: raw.eolFrom === null ? null : sanitizeOptionalText(raw.eolFrom, 128),
    isMaintained: raw.isMaintained,
    latestVersion: sanitizeOptionalText(raw.latest?.name, 128),
    latestDate: sanitizeOptionalText(raw.latest?.date, 128),
  };
}

function matchReleaseByVersion(
  releases: readonly EndOfLifeReleaseInfo[],
  version: string,
): EndOfLifeReleaseInfo | undefined {
  const cleaned = version.trim().replace(/^v/i, "");
  if (cleaned === "") {
    return undefined;
  }

  const lowerCleaned = cleaned.toLowerCase();
  const exact = releases.find((release) => release.name.toLowerCase() === lowerCleaned);
  if (exact !== undefined) {
    return exact;
  }

  const segments = cleaned.split(".");
  if (segments.length >= 2 && segments[0] !== undefined && segments[1] !== undefined) {
    const majorMinor = `${segments[0]}.${segments[1]}`.toLowerCase();
    const majorMinorMatch = releases.find((release) => release.name.toLowerCase() === majorMinor);
    if (majorMinorMatch !== undefined) {
      return majorMinorMatch;
    }
  }

  const major = segments[0]?.toLowerCase();
  if (major !== undefined && major !== "") {
    const majorMatch = releases.find((release) => release.name.toLowerCase() === major);
    if (majorMatch !== undefined) {
      return majorMatch;
    }
  }

  return undefined;
}

function selectLatestMaintainedRelease(
  releases: readonly EndOfLifeReleaseInfo[],
): EndOfLifeReleaseInfo | undefined {
  const maintained = releases.filter(
    (release) => release.isMaintained !== false && release.isEol !== true,
  );
  if (maintained.length === 0) {
    return undefined;
  }
  return maintained.find((release) => release.isLts === true) ?? maintained[0];
}

function toEndOfLifeFailure(err: unknown): AdapterFinding<EndOfLifeData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Product is not tracked on endoflife.date",
      };
    }
    return {
      status: "failed",
      errorCode: err.code,
      message: err.message,
    };
  }
  return {
    status: "failed",
    errorCode: "ENDOFLIFE_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class EndOfLifeAdapter implements ResearchAdapter<EndOfLifeData> {
  public readonly id = "endoflife";
  public readonly supportedEcosystems: readonly string[] = [
    "runtime",
    "database",
    "os",
    "framework",
    "language",
    "platform",
  ];

  private readonly httpClient: HardenedHttpClient;

  public constructor(httpClient: HardenedHttpClient) {
    this.httpClient = httpClient;
  }

  public supports(query: AdapterQuery): boolean {
    const ecosystem = query.ecosystem.trim().toLowerCase();
    return SUPPORTED_ECOSYSTEMS.has(ecosystem) && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<EndOfLifeData>> {
    signal?.throwIfAborted();

    if (!this.supports(query)) {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by endoflife.date`,
      };
    }

    const slug = normalizeEndOfLifeSlug(query.name);
    const url = `${ENDOFLIFE_BASE_URL}/${encodeURIComponent(slug)}`;
    const requestOptions = signal !== undefined ? { signal } : undefined;

    try {
      const payload = await this.httpClient.getJson(url, EndOfLifeV1ResponseSchema, requestOptions);
      const releases = payload.result.releases.map(toReleaseInfo);
      const matchedRelease =
        query.version !== undefined ? matchReleaseByVersion(releases, query.version) : undefined;
      const latestMaintainedRelease = selectLatestMaintainedRelease(releases);

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: url,
        data: {
          product: sanitizeExternalText(payload.result.name, 128),
          label: sanitizeOptionalText(payload.result.label, 128),
          matchedRelease,
          latestMaintainedRelease,
          releases,
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toEndOfLifeFailure(err);
    }
  }
}
