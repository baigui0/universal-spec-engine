import { createHash } from "node:crypto";

export type CanonicalJsonErrorCode =
  | "NON_FINITE_NUMBER"
  | "UNSUPPORTED_TYPE"
  | "CIRCULAR_REFERENCE";

export class CanonicalJsonError extends Error {
  public readonly code: CanonicalJsonErrorCode;

  public constructor(code: CanonicalJsonErrorCode, message: string) {
    super(message);
    this.name = "CanonicalJsonError";
    this.code = code;
  }
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function serializeValue(value: unknown, ancestors: Set<object>): string {
  if (value === null) {
    return "null";
  }

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number": {
      if (!Number.isFinite(value)) {
        throw new CanonicalJsonError(
          "NON_FINITE_NUMBER",
          `Cannot canonicalize non-finite number: ${String(value)}.`
        );
      }
      const normalized = Object.is(value, -0) ? 0 : value;
      return JSON.stringify(normalized);
    }
    case "string":
      return JSON.stringify(value);
    case "undefined":
    case "function":
    case "symbol":
    case "bigint":
    default:
      throw new CanonicalJsonError(
        "UNSUPPORTED_TYPE",
        `Cannot canonicalize value of type "${typeof value}".`
      );
    case "object": {
      if (ancestors.has(value)) {
        throw new CanonicalJsonError(
          "CIRCULAR_REFERENCE",
          "Cannot canonicalize circular object reference."
        );
      }

      ancestors.add(value);
      try {
        if (Array.isArray(value)) {
          const items: string[] = [];
          for (let i = 0; i < value.length; i += 1) {
            const element: unknown = value[i];
            if (element === undefined) {
              items.push("null");
            } else {
              items.push(serializeValue(element, ancestors));
            }
          }
          return `[${items.join(",")}]`;
        }

        if (value instanceof Date) {
          if (!Number.isFinite(value.getTime())) {
            throw new CanonicalJsonError(
              "NON_FINITE_NUMBER",
              "Cannot canonicalize invalid Date instance."
            );
          }
          return JSON.stringify(value.toISOString());
        }

        const record = value as Record<string, unknown>;
        const keys = Object.keys(record).sort(compareUtf16);
        const parts: string[] = [];

        for (const key of keys) {
          const propValue = record[key];
          if (propValue === undefined) {
            continue;
          }
          parts.push(`${JSON.stringify(key)}:${serializeValue(propValue, ancestors)}`);
        }

        return `{${parts.join(",")}}`;
      } finally {
        ancestors.delete(value);
      }
    }
  }
}

/**
 * Serializes a JSON-compatible value according to RFC 8785 (JSON Canonicalization Scheme).
 */
export function canonicalizeJson(value: unknown): string {
  return serializeValue(value, new Set<object>());
}

/**
 * Computes the lowercase 64-char hex SHA-256 digest of the UTF-8 RFC 8785 canonical JSON.
 */
export function sha256CanonicalJson(value: unknown): string {
  const canonical = canonicalizeJson(value);
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}
