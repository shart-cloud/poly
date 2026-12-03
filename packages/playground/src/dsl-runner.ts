/**
 * In-browser evaluator for the `@poly/dsl` TypeScript fluent DSL.
 *
 * Pipeline: `ts.transpileModule` (syntax-only, CommonJS output + source map) -> evaluate the
 * CommonJS body with a tiny `require` shim that resolves exactly two modules,
 * `"@poly/dsl"` and `"@poly/packs"`, to the real bundled packages -> read the default
 * export -> canonical `PolicySpec`. Runs identically under `bun test` and in the browser bundle.
 *
 * The `require` shim isolates *module resolution* (no `node:fs`, no network modules); it is
 * not a security boundary. Code runs with the page's privileges, like any local playground.
 */

import ts from "typescript";

import * as dsl from "../../dsl/src/index.ts";
import type { PolicySpec } from "../../dsl/src/index.ts";
import * as packs from "../../packs/src/index.ts";
import { SourceMapLookup } from "./source-map.ts";

export const DSL_MODULE_ID = "@poly/dsl";
export const PACKS_MODULE_ID = "@poly/packs";
export const DEFAULT_FILE_NAME = "policies.ts";

export type DslErrorPhase = "syntax" | "runtime" | "export";

export interface DslLocation {
  readonly line: number;
  readonly col: number;
}

export interface DslSuccess {
  readonly ok: true;
  readonly spec: PolicySpec;
  /** Canonical, pretty-printed `policy-spec.v1` JSON (what `compile_json` receives). */
  readonly specJson: string;
}

export interface DslFailure {
  readonly ok: false;
  /** Human-readable, `file:line:col - message` formatted error with a code frame when known. */
  readonly error: string;
  readonly phase: DslErrorPhase;
  readonly message: string;
  readonly location?: DslLocation | undefined;
}

export type DslResult = DslSuccess | DslFailure;

export interface EvaluateOptions {
  /** Display file name used in errors and in every policy's `sourceSpan.file`. */
  readonly fileName?: string | undefined;
}

/** Thrown by the sandboxed `require` for anything other than `@poly/dsl` / `@poly/packs`. */
export class SandboxRequireError extends Error {
  override readonly name = "SandboxRequireError";
}

const SANDBOX_MODULES: Readonly<Record<string, unknown>> = Object.freeze({
  [DSL_MODULE_ID]: dsl,
  [PACKS_MODULE_ID]: packs,
});

function sandboxRequire(id: string): unknown {
  if (Object.hasOwn(SANDBOX_MODULES, id)) {
    return SANDBOX_MODULES[id];
  }
  throw new SandboxRequireError(
    `Cannot import ${JSON.stringify(id)}: the playground sandbox only provides ` +
      `${JSON.stringify(DSL_MODULE_ID)} and ${JSON.stringify(PACKS_MODULE_ID)} ` +
      `(import { defineOrg, definePolicySet, policy, controls, escapeHatch, waiver } from "${DSL_MODULE_ID}"; ` +
      `import { finosCccBaseline, cisFoundationsBaseline, composePacks, withScopeWaiver } from "${PACKS_MODULE_ID}").`,
  );
}

function codeFrame(source: string, loc: DslLocation): string {
  const lines = source.split("\n");
  const text = lines[loc.line - 1];
  if (text === undefined) {
    return "";
  }
  const gutter = String(loc.line);
  const pad = " ".repeat(gutter.length);
  const caretPad = text.slice(0, Math.max(0, loc.col - 1)).replace(/[^\t]/g, " ");
  return `\n\n  ${gutter} | ${text}\n  ${pad} | ${caretPad}^`;
}

function failure(
  phase: DslErrorPhase,
  message: string,
  fileName: string,
  source: string,
  location?: DslLocation | undefined,
): DslFailure {
  const where = location ? `${fileName}:${location.line}:${location.col}` : fileName;
  const frame = location ? codeFrame(source, location) : "";
  return {
    ok: false,
    phase,
    message,
    location,
    error: `${where} - ${phase} error: ${message}${frame}`,
  };
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isPolicySpec(value: unknown): value is PolicySpec {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    obj.schemaVersion === dsl.POLICY_SPEC_VERSION &&
    typeof obj.org === "object" &&
    obj.org !== null &&
    !Array.isArray(obj.org) &&
    Array.isArray(obj.policies)
  );
}

function offsetToLocation(source: string, offset: number): DslLocation {
  const before = source.slice(0, offset);
  const line = before.split("\n").length;
  const col = offset - (before.lastIndexOf("\n") + 1) + 1;
  return { line, col };
}

/**
 * `captureSourceSpan()` inside the DSL sees bundle/eval stack frames in a browser, so the
 * runner re-derives each policy's `sourceSpan` from the literal `policy("<id>")` call in the
 * editor. Policies whose id is computed at runtime simply carry no span.
 */
function withEditorSourceSpans(spec: PolicySpec, source: string, fileName: string): PolicySpec {
  const policies = spec.policies.map((def) => {
    const { sourceSpan: _discarded, ...rest } = def;
    const pattern = new RegExp(`\\bpolicy\\s*\\(\\s*(["'\`])${escapeRegExp(def.id)}\\1`);
    const match = pattern.exec(source);
    if (!match) {
      return rest;
    }
    const loc = offsetToLocation(source, match.index);
    return { ...rest, sourceSpan: { file: fileName, line: loc.line, col: loc.col } };
  });
  return dsl.canonicalizeJson<PolicySpec>({ ...spec, policies });
}

function runtimeLocation(
  error: unknown,
  jsFileName: string,
  map: SourceMapLookup | undefined,
): DslLocation | undefined {
  const stack = error instanceof Error ? error.stack : undefined;
  if (!stack || !map) {
    return undefined;
  }
  const frame = new RegExp(`${escapeRegExp(jsFileName)}:(\\d+):(\\d+)`).exec(stack);
  if (!frame?.[1] || !frame[2]) {
    return undefined;
  }
  return map.original(Number(frame[1]), Number(frame[2]));
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.name && error.name !== "Error" ? `${error.name}: ${error.message}` : error.message;
  }
  return String(error);
}

type CommonJsFactory = (
  require: (id: string) => unknown,
  module: { exports: Record<string, unknown> },
  exports: Record<string, unknown>,
) => void;

/**
 * Transpiles and evaluates a TypeScript `@poly/dsl` module whose default export is a
 * `definePolicySet(...)` result (or a zero-arg function returning one). Never throws.
 */
export function evaluateDslInBrowser(source: string, options: EvaluateOptions = {}): DslResult {
  const fileName = options.fileName ?? DEFAULT_FILE_NAME;
  const jsFileName = fileName.replace(/\.tsx?$/, "") + ".playground.js";

  const transpiled = ts.transpileModule(source, {
    fileName,
    reportDiagnostics: true,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      sourceMap: true,
      inlineSources: false,
      esModuleInterop: false,
      isolatedModules: true,
    },
  });

  const syntaxError = transpiled.diagnostics?.find(
    (d) => d.category === ts.DiagnosticCategory.Error,
  );
  if (syntaxError) {
    const message = `TS${syntaxError.code}: ${ts.flattenDiagnosticMessageText(syntaxError.messageText, "\n")}`;
    const location =
      syntaxError.file && syntaxError.start !== undefined
        ? (() => {
            const pos = ts.getLineAndCharacterOfPosition(syntaxError.file, syntaxError.start);
            return { line: pos.line + 1, col: pos.character + 1 };
          })()
        : undefined;
    return failure("syntax", message, fileName, source, location);
  }

  let map: SourceMapLookup | undefined;
  try {
    map = transpiled.sourceMapText ? SourceMapLookup.fromJson(transpiled.sourceMapText) : undefined;
  } catch {
    map = undefined;
  }

  // Keep generated line numbers 1:1 with the eval'd script so stack frames map cleanly.
  const body = transpiled.outputText.replace(/\n\/\/# sourceMappingURL=.*\s*$/, "\n");
  const wrapped = `(function (require, module, exports) {${body}\n})\n//# sourceURL=${jsFileName}`;

  const mod: { exports: Record<string, unknown> } = { exports: {} };
  let exported: unknown;
  try {
    const indirectEval = eval;
    const factory = indirectEval(wrapped) as CommonJsFactory;
    factory(sandboxRequire, mod, mod.exports);
    exported = mod.exports.default;
    if (typeof exported === "function") {
      exported = (exported as () => unknown)();
    }
  } catch (error) {
    return failure(
      "runtime",
      errorMessage(error),
      fileName,
      source,
      runtimeLocation(error, jsFileName, map),
    );
  }

  if (exported === undefined) {
    return failure(
      "export",
      "module has no default export — end the file with `export default definePolicySet({ org, policies: [...] });`",
      fileName,
      source,
    );
  }
  if (exported instanceof Promise) {
    return failure(
      "export",
      "default export must be synchronous — return the definePolicySet(...) result directly, not a Promise",
      fileName,
      source,
    );
  }
  if (!isPolicySpec(exported)) {
    return failure(
      "export",
      `default export is not a PolicySpec (expected schemaVersion "${dsl.POLICY_SPEC_VERSION}", org, and policies[] — build it with definePolicySet(...))`,
      fileName,
      source,
    );
  }

  const spec = withEditorSourceSpans(dsl.canonicalizeJson(exported), source, fileName);
  return { ok: true, spec, specJson: dsl.serializePolicySet(spec) };
}
