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

export const HUGGINGFACE_BASE_URL = "https://huggingface.co/api";

const HF_SUPPORTED_ECOSYSTEMS = new Set(["huggingface", "hf", "ai_model", "llm"]);
const HF_ONE_SEGMENT_REGEX = /^[A-Za-z0-9_.-]+$/;
const HF_TWO_SEGMENT_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const HuggingFaceModelResponseSchema = z.object({
  id: z.string().optional(),
  modelId: z.string().optional(),
  author: z.string().optional(),
  sha: z.string().optional(),
  lastModified: z.string().optional(),
  private: z.boolean().optional(),
  disabled: z.boolean().optional(),
  gated: z.union([z.boolean(), z.string()]).optional(),
  pipeline_tag: z.string().optional(),
  library_name: z.string().optional(),
  tags: z.array(z.string()).default([]),
  downloads: z.number().optional(),
  likes: z.number().optional(),
});

export interface HuggingFaceModelData {
  readonly id: string;
  readonly author: string | undefined;
  readonly sha: string | undefined;
  readonly lastModified: string | undefined;
  readonly private: boolean;
  readonly disabled: boolean;
  readonly gated: boolean;
  readonly gatedMode: string | undefined;
  readonly pipelineTag: string | undefined;
  readonly libraryName: string | undefined;
  readonly tags: readonly string[];
  readonly downloads: number | undefined;
  readonly likes: number | undefined;
}

export interface HuggingFaceAdapterOptions {
  readonly token?: string | undefined;
}

function isHuggingFaceEcosystem(ecosystem: string): boolean {
  return HF_SUPPORTED_ECOSYSTEMS.has(ecosystem.trim().toLowerCase());
}

export function encodeHuggingFaceModelPath(rawName: string): string | undefined {
  const trimmed = rawName.trim();
  if (trimmed === "" || trimmed.includes("..")) {
    return undefined;
  }

  if (HF_ONE_SEGMENT_REGEX.test(trimmed)) {
    if (trimmed === ".") {
      return undefined;
    }
    return encodeURIComponent(trimmed);
  }

  if (HF_TWO_SEGMENT_REGEX.test(trimmed)) {
    const slashIdx = trimmed.indexOf("/");
    const org = trimmed.slice(0, slashIdx);
    const model = trimmed.slice(slashIdx + 1);
    if (org === "" || model === "" || org === "." || model === ".") {
      return undefined;
    }
    return `${encodeURIComponent(org)}/${encodeURIComponent(model)}`;
  }

  return undefined;
}

function normalizeGatedField(
  rawGated: boolean | string | undefined,
): { readonly gated: boolean; readonly gatedMode: string | undefined } {
  if (typeof rawGated === "boolean") {
    return { gated: rawGated, gatedMode: undefined };
  }
  if (typeof rawGated === "string") {
    const sanitized = sanitizeExternalText(rawGated, 32);
    if (sanitized === "" || sanitized.toLowerCase() === "false") {
      return { gated: false, gatedMode: undefined };
    }
    return { gated: true, gatedMode: sanitized };
  }
  return { gated: false, gatedMode: undefined };
}

function toHuggingFaceFailure(err: unknown): AdapterFinding<HuggingFaceModelData> {
  if (err instanceof HttpClientError) {
    if (err.code === "HTTP_ERROR" && err.statusCode === 404) {
      return {
        status: "not_applicable",
        reason: "Model not found on Hugging Face",
      };
    }
    if (
      err.code === "HTTP_ERROR" &&
      (err.statusCode === 401 || err.statusCode === 403)
    ) {
      return {
        status: "failed",
        errorCode: "AUTH_REQUIRED",
        message: `Authentication required or access denied by Hugging Face API (HTTP ${err.statusCode})`,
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
    errorCode: "HUGGINGFACE_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

export class HuggingFaceAdapter implements ResearchAdapter<HuggingFaceModelData> {
  public readonly id = "huggingface";
  public readonly supportedEcosystems: readonly string[] = [
    "huggingface",
    "hf",
    "ai_model",
    "llm",
  ];

  private readonly httpClient: HardenedHttpClient;
  private readonly token: string | undefined;

  public constructor(httpClient: HardenedHttpClient, options?: HuggingFaceAdapterOptions) {
    this.httpClient = httpClient;
    const rawToken = options?.token ?? process.env.HF_TOKEN;
    const trimmed = rawToken?.trim();
    if (trimmed !== undefined && trimmed.length > 0) {
      if (/[\r\n\0]/.test(trimmed)) {
        throw new Error(
          "Invalid HF_TOKEN: token must not contain CR, LF, or NUL characters.",
        );
      }
      this.token = trimmed;
    } else {
      this.token = undefined;
    }
  }

  public supports(query: AdapterQuery): boolean {
    return isHuggingFaceEcosystem(query.ecosystem) && query.name.trim().length > 0;
  }

  public async fetch(
    query: AdapterQuery,
    signal?: AbortSignal,
  ): Promise<AdapterFinding<HuggingFaceModelData>> {
    signal?.throwIfAborted();

    if (!isHuggingFaceEcosystem(query.ecosystem)) {
      return {
        status: "not_applicable",
        reason: `Ecosystem "${sanitizeExternalText(query.ecosystem, 64)}" is not supported by Hugging Face adapter`,
      };
    }

    const encodedPath = encodeHuggingFaceModelPath(query.name);
    if (encodedPath === undefined) {
      return {
        status: "not_applicable",
        reason: "Invalid Hugging Face model identifier; expected model or org/model format",
      };
    }

    const modelUrl = `${HUGGINGFACE_BASE_URL}/models/${encodedPath}`;
    const headers: Record<string, string> = {
      "User-Agent": "universal-spec-engine/0.1.0",
    };
    if (this.token !== undefined) {
      headers.Authorization = `Bearer ${this.token}`;
    }

    const requestOptions: HttpRequestOptions =
      signal !== undefined ? { headers, signal } : { headers };

    try {
      const modelInfo = await this.httpClient.getJson(
        modelUrl,
        HuggingFaceModelResponseSchema,
        requestOptions,
      );

      const rawId = modelInfo.id ?? modelInfo.modelId ?? query.name.trim();
      const gatedState = normalizeGatedField(modelInfo.gated);

      return {
        status: "verified",
        fetchedAt: new Date().toISOString(),
        sourceUrl: modelUrl,
        data: {
          id: sanitizeExternalText(rawId, 160),
          author:
            modelInfo.author !== undefined
              ? sanitizeExternalText(modelInfo.author, 80) || undefined
              : undefined,
          sha:
            modelInfo.sha !== undefined
              ? sanitizeExternalText(modelInfo.sha, 64) || undefined
              : undefined,
          lastModified:
            modelInfo.lastModified !== undefined
              ? sanitizeExternalText(modelInfo.lastModified, 64) || undefined
              : undefined,
          private: modelInfo.private ?? false,
          disabled: modelInfo.disabled ?? false,
          gated: gatedState.gated,
          gatedMode: gatedState.gatedMode,
          pipelineTag:
            modelInfo.pipeline_tag !== undefined
              ? sanitizeExternalText(modelInfo.pipeline_tag, 64) || undefined
              : undefined,
          libraryName:
            modelInfo.library_name !== undefined
              ? sanitizeExternalText(modelInfo.library_name, 64) || undefined
              : undefined,
          tags: sanitizeExternalList(modelInfo.tags, 30, 64),
          downloads: modelInfo.downloads,
          likes: modelInfo.likes,
        },
      };
    } catch (err) {
      if (isAbortError(err, signal)) {
        throw err;
      }
      return toHuggingFaceFailure(err);
    }
  }
}
