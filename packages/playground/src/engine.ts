/**
 * Typed, environment-agnostic facade over the `wasm-pack --target web` output of
 * `crates/poly-wasm`. The playground adds no compiler semantics of its own: every
 * method is a JSON round-trip through a real WASM export.
 */

import {
  isBridgeError,
  type BridgeErrorEnvelope,
  type CompileOutput,
  type PolicyBundle,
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
}

/** Browser loader: fetches the real `wasm-pack` JS glue + `.wasm` from the static server. */
export async function loadWasmInBrowser(baseUrl = "/wasm/"): Promise<PolyWasmModule> {
  const glueUrl = new URL("poly_wasm.js", new URL(baseUrl, location.href)).href;
  const wasm = (await import(glueUrl)) as PolyWasmModule;
  await wasm.default({ module_or_path: new URL("poly_wasm_bg.wasm", glueUrl) });
  return wasm;
}
