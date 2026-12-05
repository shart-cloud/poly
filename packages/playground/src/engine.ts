/**
 * Typed, environment-agnostic facade over the `wasm-pack --target web` output of
 * `crates/poly-wasm`. The playground adds no compiler semantics of its own: every
 * method is a JSON round-trip through a real WASM export.
 */

import {
  isBridgeError,
  type BridgeErrorEnvelope,
  type CheckBridgeOutput,
  type CompileOutput,
  type ConformanceVector,
  type DiffBridgeOutput,
  type ExplainBridgeOutput,
  type ImportBridgeOutput,
  type ImportCloud,
  type PolicyBundle,
  type ReportBridgeOutput,
  type SuiteReport,
  type TerraformOutput,
  type WasmVersions,
} from "./types.ts";

/** Exports of `poly_wasm.js` (mirrors the generated `poly_wasm.d.ts`). */
export interface PolyWasmModule {
  default(input?: { module_or_path: string | URL | Response | BufferSource }): Promise<unknown>;
  initSync(input: { module: BufferSource }): unknown;
  compile_json(
    specJson: string,
    schemaPackJson: string,
    lockfileJson: string,
    nowUtc: string,
    repack: boolean,
  ): string;
  /** `compile_json` + `--balance`; optional so older builds and test mocks still type-check. */
  compile_json_with_options?(
    specJson: string,
    schemaPackJson: string,
    lockfileJson: string,
    nowUtc: string,
    repack: boolean,
    balanceAwsScps: boolean,
  ): string;
  emit_terraform_json(bundleJson: string): string;
  simulate_json(bundleJson: string, suiteJson: string): string;
  validate_bundle_json(bundleJson: string, schemaPackJson: string): string;
  versions_json(): string;
  // v0.11 workbench exports — optional so older builds and minimal test mocks still type-check.
  diff_json?(oldBundleJson: string, newBundleJson: string, suitesJson: string): string;
  check_json?(
    specJson: string,
    bundleJson: string,
    schemaPackJson: string,
    nowUtc: string,
    warnExpiringDays: number,
    warnBudgetPct: number,
  ): string;
  drift_json?(bundleJson: string, snapshotJson: string, includeUnmanaged: boolean): string;
  import_aws_json?(name: string, documentJson: string, isRcp: boolean, schemaPackJson: string): string;
  import_azure_json?(name: string, documentJson: string, schemaPackJson: string): string;
  import_gcp_json?(name: string, documentJson: string, schemaPackJson: string): string;
  explain_json?(bundleJson: string, vectorJson: string): string;
  report_json?(specJson: string, compileOutputJson: string, suitesJson: string): string;
}

export type BridgeResult<T> = { readonly ok: true; readonly value: T } | {
  readonly ok: false;
  readonly error: BridgeErrorEnvelope["error"];
};

function decode<T>(raw: string): BridgeResult<T> {
  const parsed: unknown = JSON.parse(raw);
  if (isBridgeError(parsed)) {
    return { ok: false, error: parsed.error };
  }
  return { ok: true, value: parsed as T };
}

/** `kind` reported when a WASM export traps or returns unparseable output. */
export const WASM_RUNTIME_ERROR = "WASM_RUNTIME_ERROR";

/**
 * Runs one bridge call, converting any thrown error (a WASM trap/panic, a JSON
 * encode/decode failure) into a structured error result so the UI never sees
 * an unhandled exception.
 */
function guarded<T>(argument: string, call: () => string): BridgeResult<T> {
  try {
    return decode<T>(call());
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: { kind: WASM_RUNTIME_ERROR, argument, message: `WASM runtime error: ${message}` },
    };
  }
}

/** `kind` reported when the loaded WASM build predates an optional workbench export. */
export const WASM_EXPORT_MISSING = "WASM_EXPORT_MISSING";

type OptionalExport =
  | "diff_json"
  | "check_json"
  | "drift_json"
  | "import_aws_json"
  | "import_azure_json"
  | "import_gcp_json"
  | "explain_json"
  | "report_json";

function missingExport<T>(name: OptionalExport): BridgeResult<T> {
  return {
    ok: false,
    error: {
      kind: WASM_EXPORT_MISSING,
      argument: name,
      message: `This poly_wasm build has no \`${name}\` export — run \`make wasm-build && make playground-build\`.`,
    },
  };
}

/** Default `poly check --warn-expiring-days`. */
export const DEFAULT_WARN_EXPIRING_DAYS = 30;
/** Default `poly check --warn-budget-pct`. */
export const DEFAULT_WARN_BUDGET_PCT = 85;

export interface CompileRequest {
  readonly specJson: string;
  readonly nowUtc: string;
  readonly repack: boolean;
  /** Spread AWS SCP statements evenly across slots (`poly compile --balance`). Defaults to false. */
  readonly balance?: boolean | undefined;
  readonly lockfileJson?: string | undefined;
}

export class PolyEngine {
  readonly #wasm: PolyWasmModule;
  readonly #schemaPackJson: string;

  constructor(wasm: PolyWasmModule, schemaPackJson: string) {
    this.#wasm = wasm;
    this.#schemaPackJson = schemaPackJson;
  }

  versions(): WasmVersions {
    return JSON.parse(this.#wasm.versions_json()) as WasmVersions;
  }

  compile(request: CompileRequest): BridgeResult<CompileOutput> {
    const lockfileJson = request.lockfileJson ?? "";
    const withOptions = this.#wasm.compile_json_with_options;
    if (withOptions) {
      return guarded<CompileOutput>("compile_json_with_options", () =>
        withOptions.call(
          this.#wasm,
          request.specJson,
          this.#schemaPackJson,
          lockfileJson,
          request.nowUtc,
          request.repack,
          request.balance ?? false,
        ),
      );
    }
    return guarded<CompileOutput>("compile_json", () =>
      this.#wasm.compile_json(request.specJson, this.#schemaPackJson, lockfileJson, request.nowUtc, request.repack),
    );
  }

  emitTerraform(bundle: PolicyBundle): BridgeResult<TerraformOutput> {
    return guarded<TerraformOutput>("emit_terraform_json", () =>
      this.#wasm.emit_terraform_json(JSON.stringify(bundle)),
    );
  }

  simulate(bundle: PolicyBundle, suiteJson: string): BridgeResult<SuiteReport> {
    return guarded<SuiteReport>("simulate_json", () =>
      this.#wasm.simulate_json(JSON.stringify(bundle), suiteJson),
    );
  }

  /**
   * Semantic diff (`poly diff`). `suitesJson` is one `ConformanceSuite` or an array of them;
   * when non-blank every vector is simulated against both bundles to attach `behaviorFlips`.
   */
  diff(oldBundle: PolicyBundle, newBundle: PolicyBundle, suitesJson = ""): BridgeResult<DiffBridgeOutput> {
    const fn = this.#wasm.diff_json;
    if (!fn) {
      return missingExport("diff_json");
    }
    return guarded<DiffBridgeOutput>("diff_json", () =>
      fn.call(this.#wasm, JSON.stringify(oldBundle), JSON.stringify(newBundle), suitesJson),
    );
  }

  /** Day-2 health check (`poly check`). A `null` bundle skips the AWS byte-budget check. */
  check(
    specJson: string,
    bundle: PolicyBundle | null,
    nowUtc: string,
    warnExpiringDays = DEFAULT_WARN_EXPIRING_DAYS,
    warnBudgetPct = DEFAULT_WARN_BUDGET_PCT,
  ): BridgeResult<CheckBridgeOutput> {
    const fn = this.#wasm.check_json;
    if (!fn) {
      return missingExport("check_json");
    }
    return guarded<CheckBridgeOutput>("check_json", () =>
      fn.call(
        this.#wasm,
        specJson,
        bundle ? JSON.stringify(bundle) : "",
        this.#schemaPackJson,
        nowUtc,
        warnExpiringDays,
        warnBudgetPct,
      ),
    );
  }

  /**
   * Audit one legacy cloud policy document and scaffold `@poly/dsl` TypeScript
   * (`poly import {aws,azure,gcp}`). `isRcp` only applies to AWS.
   */
  importCloud(cloud: ImportCloud, name: string, documentJson: string, isRcp = false): BridgeResult<ImportBridgeOutput> {
    const pack = this.#schemaPackJson;
    const tag = <T extends object>(result: BridgeResult<T>): BridgeResult<ImportBridgeOutput> =>
      result.ok ? { ok: true, value: { cloud, ...result.value } as unknown as ImportBridgeOutput } : result;
    switch (cloud) {
      case "aws": {
        const fn = this.#wasm.import_aws_json;
        return fn
          ? tag(guarded<object>("import_aws_json", () => fn.call(this.#wasm, name, documentJson, isRcp, pack)))
          : missingExport("import_aws_json");
      }
      case "azure": {
        const fn = this.#wasm.import_azure_json;
        return fn
          ? tag(guarded<object>("import_azure_json", () => fn.call(this.#wasm, name, documentJson, pack)))
          : missingExport("import_azure_json");
      }
      default: {
        const fn = this.#wasm.import_gcp_json;
        return fn
          ? tag(guarded<object>("import_gcp_json", () => fn.call(this.#wasm, name, documentJson, pack)))
          : missingExport("import_gcp_json");
      }
    }
  }

  /** Step-by-step trace of how `bundle` decides one conformance vector (`poly explain`). */
  explain(bundle: PolicyBundle, vector: ConformanceVector | string): BridgeResult<ExplainBridgeOutput> {
    const fn = this.#wasm.explain_json;
    if (!fn) {
      return missingExport("explain_json");
    }
    const vectorJson = typeof vector === "string" ? vector : JSON.stringify(vector);
    return guarded<ExplainBridgeOutput>("explain_json", () => fn.call(this.#wasm, JSON.stringify(bundle), vectorJson));
  }

  /**
   * Compliance evidence report (`poly report`). `suitesJson` is one `SuiteReport` or an array
   * of them (blank means no conformance proofs).
   */
  report(specJson: string, compileOutput: CompileOutput, suitesJson = ""): BridgeResult<ReportBridgeOutput> {
    const fn = this.#wasm.report_json;
    if (!fn) {
      return missingExport("report_json");
    }
    return guarded<ReportBridgeOutput>("report_json", () =>
      fn.call(this.#wasm, specJson, JSON.stringify(compileOutput), suitesJson),
    );
  }
}

/** Browser loader: fetches the real `wasm-pack` JS glue + `.wasm` from the static server. */
export async function loadWasmInBrowser(baseUrl = "/wasm/"): Promise<PolyWasmModule> {
  const glueUrl = new URL("poly_wasm.js", new URL(baseUrl, location.href)).href;
  const wasm = (await import(glueUrl)) as PolyWasmModule;
  await wasm.default({ module_or_path: new URL("poly_wasm_bg.wasm", glueUrl) });
  return wasm;
}
