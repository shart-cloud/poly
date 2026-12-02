import type { SourceSpan } from "./generated/policy-spec.ts";

const INTERNAL_FILES = new Set<string>([
  normalizePath(new URL("./source-span.ts", import.meta.url).pathname),
  normalizePath(new URL("./policy.ts", import.meta.url).pathname),
  normalizePath(new URL("./index.ts", import.meta.url).pathname),
]);

function normalizePath(rawPath: string): string {
  let cleaned = rawPath.trim();
  if (cleaned.startsWith("file://")) {
    try {
      cleaned = decodeURIComponent(new URL(cleaned).pathname);
    } catch {
      cleaned = cleaned.slice("file://".length);
    }
  }
  return cleaned.replace(/\\/g, "/");
}

function toDisplayPath(normalizedPath: string): string {
  const maybeProcess = (globalThis as { process?: { cwd?: () => string } }).process;
  if (typeof maybeProcess?.cwd !== "function") {
    return normalizedPath;
  }
  const cwd = normalizePath(maybeProcess.cwd());
  const prefix = cwd.endsWith("/") ? cwd : `${cwd}/`;
  if (normalizedPath.startsWith(prefix)) {
    return normalizedPath.slice(prefix.length);
  }
  return normalizedPath;
}

/**
 * Parses a single V8 / JavaScriptCore / Bun stack frame line into a {@link SourceSpan}.
 * Returns `undefined` when the line does not contain a parseable `file:line:col` location.
 */
export function parseStackLine(line: string): SourceSpan | undefined {
  const trimmed = line.trim();
  if (!trimmed || trimmed === "Error" || trimmed.startsWith("Error:")) {
    return undefined;
  }

  let location = trimmed;

  // Match `at fnName (file:line:col)` or `at async fnName (file:line:col)`
  const parenStart = trimmed.lastIndexOf("(");
  const parenEnd = trimmed.lastIndexOf(")");
  if (parenStart !== -1 && parenEnd > parenStart) {
    location = trimmed.slice(parenStart + 1, parenEnd);
  } else if (trimmed.startsWith("at ")) {
    location = trimmed.slice(3).trim();
  } else {
    // JavaScriptCore / Safari format: `fnName@file:line:col`
    const atIdx = trimmed.indexOf("@");
    if (atIdx !== -1) {
      location = trimmed.slice(atIdx + 1).trim();
    }
  }

  const match = /^(.*):(\d+):(\d+)$/.exec(location);
  if (!match) {
    return undefined;
  }

  const rawFile = match[1];
  const rawLine = match[2];
  const rawCol = match[3];
  if (!rawFile || !rawLine || !rawCol) {
    return undefined;
  }

  const lineNum = Number.parseInt(rawLine, 10);
  const colNum = Number.parseInt(rawCol, 10);
  if (!Number.isSafeInteger(lineNum) || !Number.isSafeInteger(colNum) || lineNum < 0 || colNum < 0) {
    return undefined;
  }

  const normalized = normalizePath(rawFile);
  if (!normalized || normalized.startsWith("node:") || normalized.startsWith("bun:")) {
    return undefined;
  }

  return {
    file: normalized,
    line: lineNum,
    col: colNum,
  };
}

/**
 * Captures the first non-internal call-site {@link SourceSpan} from `new Error().stack`.
 */
export function captureSourceSpan(extraSkipFiles?: ReadonlySet<string>): SourceSpan | undefined {
  const stack = new Error().stack;
  if (!stack) {
    return undefined;
  }

  const lines = stack.split("\n");
  for (let i = 1; i < lines.length; i += 1) {
    const rawLine = lines[i];
    if (rawLine === undefined) {
      continue;
    }
    const parsed = parseStackLine(rawLine);
    if (!parsed) {
      continue;
    }
    if (INTERNAL_FILES.has(parsed.file) || extraSkipFiles?.has(parsed.file)) {
      continue;
    }
    return {
      file: toDisplayPath(parsed.file),
      line: parsed.line,
      col: parsed.col,
    };
  }

  return undefined;
}
