import path from "node:path";
import { describe, expect, it } from "vitest";
import { auditSourceText } from "../scripts/static-audit.mjs";

const SAMPLE_FILE = path.join(process.cwd(), "src", "sample.ts");

describe("static-audit.mjs (F-11)", () => {
  it("catches all prohibited bypass patterns", () => {
    const cases: Array<{ label: string; code: string }> = [
      { label: "spaced console.log", code: 'console .log("x");' },
      { label: "process.stdout.write", code: 'process.stdout.write("x");' },
      { label: "empty catch with comment", code: "try { a(); } catch {\n  // ignore\n}" },
      { label: "empty catch with block comment", code: "try { a(); } catch (e) { /* noop */ }" },
      { label: "eslint-disable", code: "// eslint-disable-next-line\nconst a = 1;" },
      { label: "@ts-nocheck", code: "// @ts-nocheck\nconst a = 1;" },
      { label: "union any array", code: "const x: string | any[] = [];" },
      { label: "generic union any", code: "type T = Record<string, any | number>;" },
      { label: "any annotation", code: "const x: any = 1;" },
      { label: "as any cast", code: "const x = y as any;" }
    ];

    for (const testCase of cases) {
      const violations = auditSourceText(testCase.code, SAMPLE_FILE);
      expect(violations.length, `Expected violation for: ${testCase.label}`).toBeGreaterThan(0);
    }
  });

  it("passes clean TypeScript code containing normal English words like company and anything", () => {
    const cleanCode = `
      // Our company builds anything safely without shortcuts.
      export function greet(company: string): string {
        const message = "Welcome to the company, anything is possible.";
        return \`\${company}: \${message}\`;
      }
    `;

    const violations = auditSourceText(cleanCode, SAMPLE_FILE);
    expect(violations).toEqual([]);
  });
});
