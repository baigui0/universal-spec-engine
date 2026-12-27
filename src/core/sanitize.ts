import { HttpClientError } from "../adapters/http-client.js";

const WHITESPACE_CONTROLS_REGEX = /[\u0009-\u000D\u0085]/g;
const STRIPPED_CONTROLS_AND_BIDI_REGEX =
  /[\u0000-\u0008\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

/**
 * Strips C0/C1 control characters, Unicode bidirectional override/isolate characters,
 * zero-width/BOM characters, and Unicode Tags block characters (OWASP LLM01:2026),
 * collapses excessive whitespace, trims, and truncates cleanly to maxLength.
 */
export function sanitizeExternalText(input: string, maxLength: number): string {
  if (maxLength <= 0) {
    return "";
  }

  const cleaned = input
    .replace(STRIPPED_CONTROLS_AND_BIDI_REGEX, "")
    .replace(WHITESPACE_CONTROLS_REGEX, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (cleaned.length <= maxLength) {
    return cleaned;
  }

  if (maxLength <= 3) {
    return cleaned.slice(0, maxLength);
  }

  return `${cleaned.slice(0, maxLength - 3).trimEnd()}...`;
}

/**
 * Sanitizes, drops empty entries, deduplicates, and caps a list of external strings.
 */
export function sanitizeExternalList(
  items: readonly string[],
  maxItems: number,
  maxItemLength: number,
): string[] {
  if (maxItems <= 0 || maxItemLength <= 0) {
    return [];
  }

  const seen = new Set<string>();
  const result: string[] = [];

  for (const item of items) {
    const sanitized = sanitizeExternalText(item, maxItemLength);
    if (sanitized === "" || seen.has(sanitized)) {
      continue;
    }
    seen.add(sanitized);
    result.push(sanitized);
    if (result.length >= maxItems) {
      break;
    }
  }

  return result;
}

/**
 * Returns true if the error or associated AbortSignal represents request cancellation.
 */
export function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted === true) {
    return true;
  }
  if (err instanceof HttpClientError && err.code === "ABORTED") {
    return true;
  }
  if (err instanceof Error && err.name === "AbortError") {
    return true;
  }
  return false;
}

/**
 * Redacts Windows UNC/drive paths and POSIX filesystem paths from error or log messages.
 */
export function stripFilesystemPaths(message: string): string {
  return message
    .replace(/\\\\[^\r\n"'`<>|]+/g, "[redacted-path]")
    .replace(/[A-Za-z]:[\\/][^\r\n"'`]+/g, "[redacted-path]")
    .replace(
      /\/(?:Users|home|tmp|var|etc|opt|srv)(?:\/[^\s/"'`]+(?: +[^\s/"'`]+)*(?=\/))*(?:\/[^\s"'`]+|\/)?/g,
      "[redacted-path]"
    )
    .replace(/(?:\/[\w.-]+){2,}/g, "[redacted-path]");
}
