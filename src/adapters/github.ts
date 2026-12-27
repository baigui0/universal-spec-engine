import { z } from "zod";
import { isAbortError, sanitizeExternalText } from "../core/sanitize.js";
import {
  HttpClientError,
  type HardenedHttpClient,
  type HttpRequestOptions,
} from "./http-client.js";
import type { AdapterFinding, AdapterQuery, ResearchAdapter } from "./types.js";

export const GITHUB_BASE_URL = "https://api.github.com";

const GITHUB_SUPPORTED_ECOSYSTEMS = new Set(["github", "repo", "repository"]);
const GITHUB_REPO_TARGET_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const GitHubRepoResponseSchema = z.object({
  full_name: z.string(),
  archived: z.boolean().optional(),
  disabled: z.boolean().optional(),
  default_branch: z.string().optional(),
  stargazers_count: z.number().optional(),
  open_issues_count: z.number().optional(),
  pushed_at: z.string().nullable().optional(),
  license: z
    .object({
      spdx_id: z.string().nullable().optional(),
    })
    .nullable()
    .optional(),
  description: z.string().nullable().optional(),
  html_url: z.string().optional(),
});

const GitHubReleaseResponseSchema = z.object({
  tag_name: z.string(),
  name: z.string().nullable().optional(),
  published_at: z.string().nullable().optional(),
  prerelease: z.boolean().optional(),
  html_url: z.string().optional(),
});

export interface GitHubReleaseData {
  readonly tagName: string;
  readonly name: string | undefined;
  readonly publishedAt: string | undefined;
  readonly prerelease: boolean;
  readonly htmlUrl: string | undefined;
}

export interface GitHubRepoData {
  readonly fullName: string;
  readonly archived: boolean;
  readonly disabled: boolean;
  readonly defaultBranch: string | undefined;
  readonly stars: number | undefined;
  readonly openIssues: number | undefined;
  readonly pushedAt: string | undefined;
  readonly licenseSpdx: string | undefined;
  readonly description: string | undefined;
  readonly htmlUrl: string | undefined;
  readonly latestRelease: GitHubReleaseData | undefined;
}

export interface GitHubAdapterOptions {
  readonly token?: string | undefined;
}

function isGitHubEcosystem(ecosystem: string): boolean {
  return GITHUB_SUPPORTED_ECOSYSTEMS.has(ecosystem.trim().toLowerCase());
}

export function parseGitHubRepoTarget(
  rawName: string,
): { readonly owner: string; readonly repo: string } | undefined {
  const trimmed = rawName.trim();
  if (!GITHUB_REPO_TARGET_REGEX.test(trimmed) || trimmed.includes("..")) {
    return undefined;
  }

  const slashIdx = trimmed.indexOf("/");
  const owner = trimmed.slice(0, slashIdx);
  const repo = trimmed.slice(slashIdx + 1);
  if (owner === "" || repo === "" || owner === "." || repo === ".") {
    return undefined;
  }

  return { owner, repo };
}

function toGitHubFailure(err: unknown): AdapterFinding<GitHubRepoData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Repository not found on GitHub",
      };
    }
    if (err.code === "HTTP_ERROR" && err.statusCode === 429) {
      return {
        status: "failed",
        errorCode: "RATE_LIMITED",
        message: "GitHub API rate limit exceeded (HTTP 429)",
      };
    }
    if (err.code === "HTTP_ERROR" && err.statusCode === 403) {
      return {
        status: "failed",
        errorCode: "FORBIDDEN",
        message: "GitHub API access forbidden or rate-limited (HTTP 403)",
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
    errorCode: "GITHUB_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class GitHubAdapter implements ResearchAdapter<GitHubRepoData> {
  public readonly id = "github";
  public readonly supportedEcosystems: readonly string[] = ["github", "repo", "repository"];

  private readonly httpClient: HardenedHttpClient;
  private readonly token: string | undefined;

  public constructor(httpClient: HardenedHttpClient, options?: GitHubAdapterOptions) {
    this.httpClient = httpClient;
    const rawToken = options?.token ?? process.env.GITHUB_TOKEN;
    const trimmed = rawToken?.trim();
    if (trimmed !== undefined && trimmed.length > 0) {
      if (/[\r\n\0]/.test(trimmed)) {
        throw new Error(
          "Invalid GITHUB_TOKEN: token must not contain CR, LF, or NUL characters.",
        );
      }
      this.token = trimmed;
    } else {
      this.token = undefined;
    }
  }

  public supports(query: AdapterQuery): boolean {
    return isGitHubEcosystem(query.ecosystem) && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<GitHubRepoData>> {
    signal?.throwIfAborted();

    if (!isGitHubEcosystem(query.ecosystem)) {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by GitHub adapter`,
      };
    }

    const parsedTarget = parseGitHubRepoTarget(query.name);
    if (parsedTarget === undefined) {
      return {
        status: "not_applicable",
        reason: "Invalid GitHub repository target; expected safe owner/repo format",
      };
    }

    const encodedOwner = encodeURIComponent(parsedTarget.owner);
    const encodedRepo = encodeURIComponent(parsedTarget.repo);
    const repoUrl = `${GITHUB_BASE_URL}/repos/${encodedOwner}/${encodedRepo}`;
    const releaseUrl = `${repoUrl}/releases/latest`;

    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "universal-spec-engine/0.1.0",
    };
    if (this.token !== undefined) {
      headers.Authorization = `Bearer ${this.token}`;
    }

    const requestOptions: HttpRequestOptions =
      signal !== undefined ? { headers, signal } : { headers };

    try {
      const repoInfo = await this.httpClient.getJson(
        repoUrl,
        GitHubRepoResponseSchema,
        requestOptions,
      );

      let latestRelease: GitHubReleaseData | undefined;
      try {
        const releaseInfo = await this.httpClient.getJson(
          releaseUrl,
          GitHubReleaseResponseSchema,
          requestOptions,
        );
        latestRelease = {
          tagName: sanitizeExternalText(releaseInfo.tag_name, 128),
          name:
            releaseInfo.name !== undefined && releaseInfo.name !== null
              ? sanitizeExternalText(releaseInfo.name, 128) || undefined
              : undefined,
          publishedAt:
            releaseInfo.published_at !== undefined && releaseInfo.published_at !== null
              ? sanitizeExternalText(releaseInfo.published_at, 64) || undefined
              : undefined,
          prerelease: releaseInfo.prerelease ?? false,
          htmlUrl:
            releaseInfo.html_url !== undefined
              ? sanitizeExternalText(releaseInfo.html_url, 256) || undefined
              : undefined,
        };
      } catch (releaseErr) {
        if (isAbortError(releaseErr, signal)) {
          throw releaseErr;
        }
        if (
          releaseErr instanceof HttpClientError &&
          releaseErr.code === "HTTP_ERROR" &&
          releaseErr.statusCode === 404
        ) {
          latestRelease = undefined;
        } else {
          throw releaseErr;
        }
      }

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: repoUrl,
        data: {
          fullName: sanitizeExternalText(repoInfo.full_name, 128),
          archived: repoInfo.archived ?? false,
          disabled: repoInfo.disabled ?? false,
          defaultBranch:
            repoInfo.default_branch !== undefined
              ? sanitizeExternalText(repoInfo.default_branch, 64) || undefined
              : undefined,
          stars: repoInfo.stargazers_count,
          openIssues: repoInfo.open_issues_count,
          pushedAt:
            repoInfo.pushed_at !== undefined && repoInfo.pushed_at !== null
              ? sanitizeExternalText(repoInfo.pushed_at, 64) || undefined
              : undefined,
          licenseSpdx:
            repoInfo.license?.spdx_id !== undefined && repoInfo.license.spdx_id !== null
              ? sanitizeExternalText(repoInfo.license.spdx_id, 64) || undefined
              : undefined,
          description:
            repoInfo.description !== undefined && repoInfo.description !== null
              ? sanitizeExternalText(repoInfo.description, 300) || undefined
              : undefined,
          htmlUrl:
            repoInfo.html_url !== undefined
              ? sanitizeExternalText(repoInfo.html_url, 256) || undefined
              : undefined,
          latestRelease,
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toGitHubFailure(err);
    }
  }
}
