/**
 * Typed, environment-agnostic facade over the `wasm-pack --target web` output of
 * `crates/polyscript-wasm`. The playground adds no compiler semantics of its own: every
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

/** Exports of `polyscript_wasm.js` (mirrors the generated `polyscript_wasm.d.ts`). */
export interface PolyscriptWasmModule {
  default(input?: { module_or_path: string | URL | Response | BufferSource }): Promise<unknown>;
  initSync(input: { module: BufferSource }): unknown;
  compile_json(
    specJson: string,
    schemaPackJson: string,
    lockfileJson: string,
    nowUtc: string,
    repack: boolean,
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

export interface CompileRequest {
  readonly specJson: string;
  readonly nowUtc: string;
  readonly repack: boolean;
  readonly lockfileJson?: string | undefined;
}

export class PolyscriptEngine {
  readonly #wasm: PolyscriptWasmModule;
  readonly #schemaPackJson: string;

  constructor(wasm: PolyscriptWasmModule, schemaPackJson: string) {
    this.#wasm = wasm;
    this.#schemaPackJson = schemaPackJson;
  }

  versions(): WasmVersions {
    return JSON.parse(this.#wasm.versions_json()) as WasmVersions;
  }

  compile(request: CompileRequest): BridgeResult<CompileOutput> {
    return decode<CompileOutput>(
      this.#wasm.compile_json(
        request.specJson,
        this.#schemaPackJson,
        request.lockfileJson ?? "",
        request.nowUtc,
        request.repack,
      ),
    );
  }

  emitTerraform(bundle: PolicyBundle): BridgeResult<TerraformOutput> {
    return decode<TerraformOutput>(this.#wasm.emit_terraform_json(JSON.stringify(bundle)));
  }

  simulate(bundle: PolicyBundle, suiteJson: string): BridgeResult<SuiteReport> {
    return decode<SuiteReport>(this.#wasm.simulate_json(JSON.stringify(bundle), suiteJson));
  }
}

/** Browser loader: fetches the real `wasm-pack` JS glue + `.wasm` from the static server. */
export async function loadWasmInBrowser(baseUrl = "/wasm/"): Promise<PolyscriptWasmModule> {
  const glueUrl = new URL("polyscript_wasm.js", new URL(baseUrl, location.href)).href;
  const wasm = (await import(glueUrl)) as PolyscriptWasmModule;
  await wasm.default({ module_or_path: new URL("polyscript_wasm_bg.wasm", glueUrl) });
  return wasm;
}
