import { readdir, readFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SRC_DIR = join(process.cwd(), "src");

const RAW_COMMENT_DIRECTIVE_RULES = [
  { name: "no-ts-ignore", regex: /@ts-ignore\b/ },
  { name: "no-ts-expect-error", regex: /@ts-expect-error\b/ },
  { name: "no-ts-nocheck", regex: /@ts-nocheck\b/ },
  { name: "no-eslint-disable", regex: /\beslint-disable\b/ },
  { name: "no-todo", regex: /\bTODO\b/ },
  { name: "no-fixme", regex: /\bFIXME\b/ },
  { name: "no-hack", regex: /\bHACK\b/ }
];

const CODE_LINE_RULES = [
  { name: "no-any-annotation", regex: /:\s*any\b/ },
  { name: "no-any-cast", regex: /\bas\s+any\b/ },
  { name: "no-any-generic", regex: /<[^>\n]*\bany\b[^>\n]*>/ },
  { name: "no-any-union-left", regex: /\bany\s*\|/ },
  { name: "no-any-union-right", regex: /\|\s*any\b/ },
  { name: "no-any-array", regex: /\bany\s*\[\s*\]/ },
  { name: "no-console-log", regex: /\bconsole\s*\.\s*log\s*\(/ },
  { name: "no-stdout-write", regex: /\bprocess\s*\.\s*stdout\s*\.\s*write\s*\(/ }
];

const EMPTY_CATCH_REGEX = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;

function stripCommentsPreservingLines(content) {
  let out = "";
  let i = 0;
  const len = content.length;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < len) {
        const c = content[i];
        out += c;
        if (c === "\\") {
          if (i + 1 < len) {
            out += content[i + 1];
            i += 2;
            continue;
          }
        } else if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < len && content[i] !== "\n") {
        out += content[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < len) {
        if (content[i] === "*" && content[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += content[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function stripStringsAndCommentsPreservingLines(content) {
  let out = "";
  let i = 0;
  const len = content.length;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out += " ";
      i += 1;
      while (i < len) {
        const c = content[i];
        if (c === "\\") {
          out += " ";
          if (i + 1 < len) {
            out += content[i + 1] === "\n" ? "\n" : " ";
            i += 2;
            continue;
          }
        } else if (c === quote) {
          out += " ";
          i += 1;
          break;
        } else {
          out += c === "\n" ? "\n" : " ";
        }
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < len && content[i] !== "\n") {
        out += content[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < len) {
        if (content[i] === "*" && content[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += content[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

async function collectTsFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectTsFiles(fullPath)));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      files.push(fullPath);
    }
  }
  return files;
}

function lineNumberAt(content, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (content.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

export function auditSourceText(content, filePath) {
  const relPath = relative(process.cwd(), filePath).replaceAll("\\", "/");
  const violations = [];

  const rawLines = content.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i += 1) {
    const lineText = rawLines[i] ?? "";
    for (const rule of RAW_COMMENT_DIRECTIVE_RULES) {
      if (rule.regex.test(lineText)) {
        violations.push(`${relPath}:${i + 1}:${rule.name}`);
      }
    }
  }

  const codeOnly = stripStringsAndCommentsPreservingLines(content);
  const codeLines = codeOnly.split(/\r?\n/);
  for (let i = 0; i < codeLines.length; i += 1) {
    const lineText = codeLines[i] ?? "";
    for (const rule of CODE_LINE_RULES) {
      if (rule.regex.test(lineText)) {
        violations.push(`${relPath}:${i + 1}:${rule.name}`);
      }
    }
  }

  const commentsStripped = stripCommentsPreservingLines(content);
  EMPTY_CATCH_REGEX.lastIndex = 0;
  let match = EMPTY_CATCH_REGEX.exec(commentsStripped);
  while (match !== null) {
    const line = lineNumberAt(commentsStripped, match.index);
    violations.push(`${relPath}:${line}:no-empty-catch`);
    match = EMPTY_CATCH_REGEX.exec(commentsStripped);
  }

  return violations;
}

async function run() {
  const files = await collectTsFiles(SRC_DIR);
  const violations = [];

  for (const filePath of files) {
    const content = await readFile(filePath, "utf8");
    violations.push(...auditSourceText(content, filePath));
  }

  if (violations.length > 0) {
    for (const v of violations) {
      process.stderr.write(`${v}\n`);
    }
    process.exitCode = 1;
    return;
  }

  process.stdout.write(`static-audit: passed (${files.length} file(s) scanned, 0 violations)\n`);
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  await run();
}
