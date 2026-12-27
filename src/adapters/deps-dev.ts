import { z } from "zod";
import { isAbortError, sanitizeExternalList, sanitizeExternalText } from "../core/sanitize.js";
import { HttpClientError, type HardenedHttpClient } from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const DEPS_DEV_BASE_URL = "https://api.deps.dev/v3";

export type DepsDevSystem =
  | "npm"
  | "pypi"
  | "maven"
  | "cargo"
  | "go"
  | "nuget"
  | "rubygems";

const DEPS_DEV_SYSTEM_MAP: Readonly<Record<string, DepsDevSystem>> = {
  npm: "npm",
  pypi: "pypi",
  maven: "maven",
  cargo: "cargo",
  "crates.io": "cargo",
  go: "go",
  nuget: "nuget",
  rubygems: "rubygems",
};

const DepsDevVersionKeySchema = z.object({
  system: z.string(),
  name: z.string(),
  version: z.string(),
});

const DepsDevPackageVersionSummarySchema = z.object({
  versionKey: DepsDevVersionKeySchema,
  publishedAt: z.string().optional(),
  isDefault: z.boolean().optional(),
  isDeprecated: z.boolean().optional(),
});

const DepsDevPackageResponseSchema = z.object({
  packageKey: z
    .object({
      system: z.string(),
      name: z.string(),
    })
    .optional(),
  versions: z.array(DepsDevPackageVersionSummarySchema).default([]),
});

const DepsDevAdvisoryKeySchema = z.object({
  id: z.string(),
});

const DepsDevVersionResponseSchema = z.object({
  versionKey: DepsDevVersionKeySchema,
  publishedAt: z.string().optional(),
  isDefault: z.boolean().optional(),
  isDeprecated: z.boolean().optional(),
  deprecatedReason: z.string().optional(),
  licenses: z.array(z.string()).optional(),
  advisoryKeys: z.array(DepsDevAdvisoryKeySchema).optional(),
});

export interface DepsDevData {
  readonly system: DepsDevSystem;
  readonly name: string;
  readonly version: string;
  readonly latestDefaultVersion: string | undefined;
  readonly isDefault: boolean;
  readonly isDeprecated: boolean;
  readonly deprecatedReason: string | undefined;
  readonly publishedAt: string | undefined;
  readonly licenses: readonly string[];
  readonly advisoryIds: readonly string[];
}

export function normalizeDepsDevSystem(ecosystem: string): DepsDevSystem | undefined {
  const normalized = ecosystem.trim().toLowerCase();
  return DEPS_DEV_SYSTEM_MAP[normalized];
}

function selectLatestVersion(
  versions: readonly z.infer<typeof DepsDevPackageVersionSummarySchema>[],
): string | undefined {
  const defaultEntry = versions.find((entry) => entry.isDefault === true);
  if (defaultEntry !== undefined) {
    return defaultEntry.versionKey.version;
  }

  let latestByDate: string | undefined;
  let latestTimestamp = Number.NEGATIVE_INFINITY;

  for (const entry of versions) {
    if (entry.publishedAt !== undefined) {
      const parsed = Date.parse(entry.publishedAt);
      if (!Number.isNaN(parsed) && parsed >= latestTimestamp) {
        latestTimestamp = parsed;
        latestByDate = entry.versionKey.version;
      }
    }
  }

  if (latestByDate !== undefined) {
    return latestByDate;
  }

  return versions.at(-1)?.versionKey.version;
}

function toDepsDevFailure(err: unknown): AdapterFinding<DepsDevData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Package or version not indexed on deps.dev",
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
    errorCode: "DEPS_DEV_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class DepsDevAdapter implements ResearchAdapter<DepsDevData> {
  public readonly id = "deps-dev";
  public readonly supportedEcosystems: readonly string[] = [
    "npm",
    "pypi",
    "maven",
    "cargo",
    "go",
    "nuget",
    "rubygems",
  ];

  private readonly httpClient: HardenedHttpClient;

  public constructor(httpClient: HardenedHttpClient) {
    this.httpClient = httpClient;
  }

  public supports(query: AdapterQuery): boolean {
    return normalizeDepsDevSystem(query.ecosystem) !== undefined && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<DepsDevData>> {
    signal?.throwIfAborted();

    const system = normalizeDepsDevSystem(query.ecosystem);
    const trimmedName = query.name.trim();
    if (system === undefined || trimmedName === "") {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by deps.dev`,
      };
    }

    const encodedName = encodeURIComponent(trimmedName);
    const packageUrl = `${DEPS_DEV_BASE_URL}/systems/${system}/packages/${encodedName}`;
    const requestOptions = signal !== undefined ? { signal } : undefined;

    try {
      const packageInfo = await this.httpClient.getJson(
        packageUrl,
        DepsDevPackageResponseSchema,
        requestOptions,
      );

      const latestDefaultVersion = selectLatestVersion(packageInfo.versions);
      const requestedVersion = query.version?.trim();
      const targetVersion =
        requestedVersion !== undefined && requestedVersion.length > 0
          ? requestedVersion
          : latestDefaultVersion;

      if (targetVersion === undefined || targetVersion.length === 0) {
        return {
          status: "not_applicable",
          reason: `No versions indexed for ${system}:${trimmedName} on deps.dev`,
        };
      }

      const encodedVersion = encodeURIComponent(targetVersion);
      const versionUrl = `${DEPS_DEV_BASE_URL}/systems/${system}/packages/${encodedName}/versions/${encodedVersion}`;

      const versionInfo = await this.httpClient.getJson(
        versionUrl,
        DepsDevVersionResponseSchema,
        requestOptions,
      );

      const matchingSummary = packageInfo.versions.find(
        (entry) => entry.versionKey.version === versionInfo.versionKey.version,
      );

      const isDefault = versionInfo.isDefault ?? matchingSummary?.isDefault ?? false;
      const isDeprecated = versionInfo.isDeprecated ?? matchingSummary?.isDeprecated ?? false;
      const advisoryIds = sanitizeExternalList(
        (versionInfo.advisoryKeys ?? []).map((key) => key.id),
        100,
        64,
      );
      const sanitizedLicenses = sanitizeExternalList(versionInfo.licenses ?? [], 20, 64);
      const sanitizedDeprecatedReason =
        versionInfo.deprecatedReason !== undefined
          ? sanitizeExternalText(versionInfo.deprecatedReason, 300) || undefined
          : undefined;
      const rawPublishedAt = versionInfo.publishedAt ?? matchingSummary?.publishedAt;
      const sanitizedPublishedAt =
        rawPublishedAt !== undefined ? sanitizeExternalText(rawPublishedAt, 64) || undefined : undefined;
      const sanitizedLatestDefault =
        latestDefaultVersion !== undefined
          ? sanitizeExternalText(latestDefaultVersion, 128) || undefined
          : undefined;

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: versionUrl,
        data: {
          system,
          name: sanitizeExternalText(versionInfo.versionKey.name, 256),
          version: sanitizeExternalText(versionInfo.versionKey.version, 128),
          latestDefaultVersion: sanitizedLatestDefault,
          isDefault,
          isDeprecated,
          deprecatedReason: sanitizedDeprecatedReason,
          publishedAt: sanitizedPublishedAt,
          licenses: sanitizedLicenses,
          advisoryIds,
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toDepsDevFailure(err);
    }
  }
}
