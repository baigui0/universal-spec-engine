import { z } from "zod";
import {
  isAbortError,
  sanitizeExternalList,
  sanitizeExternalText,
} from "../core/sanitize.js";
import {
  HttpClientError,
  type HardenedHttpClient,
  type HttpRequestOptions,
} from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const MODRINTH_BASE_URL = "https://api.modrinth.com/v2";

const MODRINTH_SUPPORTED_ECOSYSTEMS = new Set(["modrinth", "minecraft_mod", "minecraft"]);
const UNSAFE_MODRINTH_ID_REGEX = /[\s/\\?#\u0000-\u001F\u007F]/;

const ModrinthProjectResponseSchema = z.object({
  id: z.string(),
  slug: z.string(),
  title: z.string(),
  project_type: z.string().optional(),
  status: z.string().optional(),
  game_versions: z.array(z.string()).default([]),
  loaders: z.array(z.string()).default([]),
  downloads: z.number().optional(),
  updated: z.string().optional(),
  license: z
    .object({
      id: z.string().nullable().optional(),
    })
    .nullable()
    .optional(),
  versions: z.array(z.string()).default([]),
});

const ModrinthVersionSchema = z.object({
  id: z.string(),
  version_number: z.string(),
  version_type: z.string().optional(),
  status: z.string().optional(),
  game_versions: z.array(z.string()).default([]),
  loaders: z.array(z.string()).default([]),
  date_published: z.string().optional(),
});

const ModrinthVersionsResponseSchema = z.array(ModrinthVersionSchema);

export interface ModrinthVersionData {
  readonly id: string;
  readonly versionNumber: string;
  readonly versionType: string | undefined;
  readonly gameVersions: readonly string[];
  readonly loaders: readonly string[];
  readonly datePublished: string | undefined;
}

export interface ModrinthProjectData {
  readonly id: string;
  readonly slug: string;
  readonly title: string;
  readonly projectType: string | undefined;
  readonly status: string | undefined;
  readonly gameVersions: readonly string[];
  readonly loaders: readonly string[];
  readonly downloads: number | undefined;
  readonly updated: string | undefined;
  readonly licenseId: string | undefined;
  readonly latestVersion: ModrinthVersionData | undefined;
  readonly requestedVersionMatched: boolean | undefined;
  readonly matchedKind?: "version_number" | "game_version" | "none" | undefined;
  readonly historicalGameVersionDropped?: boolean | undefined;
}

function isModrinthEcosystem(ecosystem: string): boolean {
  return MODRINTH_SUPPORTED_ECOSYSTEMS.has(ecosystem.trim().toLowerCase());
}

export function isSafeModrinthIdentifier(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "." || trimmed === ".." || trimmed.includes("..")) {
    return false;
  }
  return !UNSAFE_MODRINTH_ID_REGEX.test(trimmed);
}

function isActiveModrinthVersion(version: z.infer<typeof ModrinthVersionSchema>): boolean {
  return version.status !== "archived" && version.status !== "rejected";
}

function versionMatchesQuery(
  version: z.infer<typeof ModrinthVersionSchema>,
  requestedVersion: string | undefined,
): boolean {
  if (requestedVersion === undefined || requestedVersion === "") {
    return false;
  }
  return (
    version.version_number === requestedVersion ||
    version.game_versions.includes(requestedVersion)
  );
}

function selectNewestVersion(
  versions: readonly z.infer<typeof ModrinthVersionSchema>[],
  requestedVersion: string | undefined,
): z.infer<typeof ModrinthVersionSchema> | undefined {
  let best: z.infer<typeof ModrinthVersionSchema> | undefined;
  let bestTime = Number.NEGATIVE_INFINITY;

  for (const candidate of versions) {
    const parsedTime =
      candidate.date_published !== undefined ? Date.parse(candidate.date_published) : Number.NaN;
    const candidateTime = Number.isNaN(parsedTime) ? Number.NEGATIVE_INFINITY : parsedTime;

    if (best === undefined) {
      best = candidate;
      bestTime = candidateTime;
      continue;
    }

    if (candidateTime > bestTime) {
      best = candidate;
      bestTime = candidateTime;
      continue;
    }

    if (candidateTime === bestTime) {
      const candidateMatches = versionMatchesQuery(candidate, requestedVersion);
      const bestMatches = versionMatchesQuery(best, requestedVersion);
      if (candidateMatches && !bestMatches) {
        best = candidate;
        continue;
      }
      if (candidateMatches === bestMatches) {
        const candidateIsRelease = candidate.version_type === "release";
        const bestIsRelease = best.version_type === "release";
        if (candidateIsRelease && !bestIsRelease) {
          best = candidate;
        }
      }
    }
  }

  return best;
}

function toModrinthFailure(err: unknown): AdapterFinding<ModrinthProjectData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Project not found on Modrinth",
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
    errorCode: "MODRINTH_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class ModrinthAdapter implements ResearchAdapter<ModrinthProjectData> {
  public readonly id = "modrinth";
  public readonly supportedEcosystems: readonly string[] = [
    "modrinth",
    "minecraft_mod",
    "minecraft",
  ];

  private readonly httpClient: HardenedHttpClient;

  public constructor(httpClient: HardenedHttpClient) {
    this.httpClient = httpClient;
  }

  public supports(query: AdapterQuery): boolean {
    return isModrinthEcosystem(query.ecosystem) && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<ModrinthProjectData>> {
    signal?.throwIfAborted();

    if (!isModrinthEcosystem(query.ecosystem)) {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by Modrinth adapter`,
      };
    }

    const trimmedSlug = query.name.trim();
    if (!isSafeModrinthIdentifier(trimmedSlug)) {
      return {
        status: "not_applicable",
        reason: "Invalid Modrinth project slug or identifier",
      };
    }

    const encodedSlug = encodeURIComponent(trimmedSlug);
    const projectUrl = `${MODRINTH_BASE_URL}/project/${encodedSlug}`;
    const headers: Record<string, string> = {
      "User-Agent": "universal-spec-engine/0.1.0 (https://github.com/universal-spec-engine)",
    };
    const requestOptions: HttpRequestOptions =
      signal !== undefined ? { headers, signal } : { headers };

    try {
      const project = await this.httpClient.getJson(
        projectUrl,
        ModrinthProjectResponseSchema,
        requestOptions,
      );

      const requestedVersion = query.version?.trim();
      const hasRequestedVersion =
        requestedVersion !== undefined && requestedVersion.length > 0;

      let fetchedVersions: readonly z.infer<typeof ModrinthVersionSchema>[] = [];
      const recentIds = project.versions
        .slice(-5)
        .filter((versionId) => isSafeModrinthIdentifier(versionId));

      if (recentIds.length > 0) {
        const versionsUrl = `${MODRINTH_BASE_URL}/versions?ids=${encodeURIComponent(JSON.stringify(recentIds))}`;
        fetchedVersions = await this.httpClient.getJson(
          versionsUrl,
          ModrinthVersionsResponseSchema,
          requestOptions,
        );
      }

      const newest = selectNewestVersion(
        fetchedVersions,
        hasRequestedVersion ? requestedVersion : undefined,
      );

      const latestVersion: ModrinthVersionData | undefined =
        newest !== undefined
          ? {
              id: sanitizeExternalText(newest.id, 64),
              versionNumber: sanitizeExternalText(newest.version_number, 64),
              versionType:
                newest.version_type !== undefined
                  ? sanitizeExternalText(newest.version_type, 32) || undefined
                  : undefined,
              gameVersions: sanitizeExternalList(newest.game_versions, 50, 32),
              loaders: sanitizeExternalList(newest.loaders, 20, 32),
              datePublished:
                newest.date_published !== undefined
                  ? sanitizeExternalText(newest.date_published, 64) || undefined
                  : undefined,
            }
          : undefined;

      let requestedVersionMatched: boolean | undefined;
      let matchedKind: "version_number" | "game_version" | "none" | undefined;
      let historicalGameVersionDropped: boolean | undefined;

      if (hasRequestedVersion) {
        const activeRecentVersions = fetchedVersions.filter(isActiveModrinthVersion);
        if (
          activeRecentVersions.some(
            (v) => v.version_number === requestedVersion || v.id === requestedVersion,
          )
        ) {
          requestedVersionMatched = true;
          matchedKind = "version_number";
        } else if (
          activeRecentVersions.some((v) => v.game_versions.includes(requestedVersion))
        ) {
          requestedVersionMatched = true;
          matchedKind = "game_version";
        } else {
          let matchedOlderVersion = false;
          if (isSafeModrinthIdentifier(requestedVersion)) {
            const singleVersionUrl = `${MODRINTH_BASE_URL}/project/${encodedSlug}/version/${encodeURIComponent(requestedVersion)}`;
            try {
              const olderVersion = await this.httpClient.getJson(
                singleVersionUrl,
                ModrinthVersionSchema,
                requestOptions,
              );
              if (isActiveModrinthVersion(olderVersion)) {
                requestedVersionMatched = true;
                matchedKind = "version_number";
                matchedOlderVersion = true;
              }
            } catch (versionErr) {
              if (isAbortError(versionErr, signal)) {
                throw versionErr;
              }
              if (
                !(
                  versionErr instanceof HttpClientError &&
                  versionErr.code === "HTTP_ERROR" &&
                  versionErr.statusCode === 404
                )
              ) {
                throw versionErr;
              }
            }
          }

          if (!matchedOlderVersion) {
            requestedVersionMatched = false;
            matchedKind = "none";
            if (project.game_versions.includes(requestedVersion)) {
              historicalGameVersionDropped = true;
            }
          }
        }
      }

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: projectUrl,
        data: {
          id: sanitizeExternalText(project.id, 64),
          slug: sanitizeExternalText(project.slug, 64),
          title: sanitizeExternalText(project.title, 160),
          projectType:
            project.project_type !== undefined
              ? sanitizeExternalText(project.project_type, 32) || undefined
              : undefined,
          status:
            project.status !== undefined
              ? sanitizeExternalText(project.status, 32) || undefined
              : undefined,
          gameVersions: sanitizeExternalList(project.game_versions, 50, 32),
          loaders: sanitizeExternalList(project.loaders, 20, 32),
          downloads: project.downloads,
          updated:
            project.updated !== undefined
              ? sanitizeExternalText(project.updated, 64) || undefined
              : undefined,
          licenseId:
            project.license?.id !== undefined && project.license.id !== null
              ? sanitizeExternalText(project.license.id, 64) || undefined
              : undefined,
          latestVersion,
          requestedVersionMatched,
          ...(matchedKind !== undefined ? { matchedKind } : {}),
          ...(historicalGameVersionDropped !== undefined
            ? { historicalGameVersionDropped }
            : {}),
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toModrinthFailure(err);
    }
  }
}
