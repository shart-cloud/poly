/**
 * Simulator orchestration over `simulate_json`.
 *
 * Conformance suites model the real deployment lifecycle: a bundle is compiled once at a
 * *deploy clock* (the suite's reference clock — its earliest vector `nowUtc`) and is then
 * evaluated by the cloud at each vector's own `nowUtc`. Waivers therefore compile into
 * time-conditioned artifacts (`DateGreaterThan aws:CurrentTime`, Azure `expiresOn`, GCP
 * `request.time` CEL) that keep enforcing after expiry. Overriding every vector clock with the
 * top-bar UTC clock replays the whole suite "as of" that instant against the same deployed
 * bundle, which is what makes sandbox / principal waivers flip live.
 */

import type { BridgeResult, PolyscriptEngine } from "./engine.ts";
import type {
  CompileOutput,
  ConformanceSuite,
  ConformanceVector,
  Diagnostic,
  SuiteReport,
  VectorResult,
} from "./types.ts";

export interface SimulationRequest {
  readonly specJson: string;
  readonly suite: ConformanceSuite;
  readonly repack: boolean;
  /** When set, every vector's `nowUtc` is replaced with this instant. */
  readonly overrideClock: string | null;
  /** Reuse a compile that already ran at the deploy clock (avoids a second WASM compile). */
  readonly reuse?: { readonly nowUtc: string; readonly output: BridgeResult<CompileOutput> } | undefined;
}

export interface VectorRow {
  readonly vector: ConformanceVector;
  readonly result: VectorResult | undefined;
  readonly effectiveClock: string;
  readonly clockOverridden: boolean;
  /** Decision differs from the recorded expectation *because* the vector clock was overridden. */
  readonly flippedByClock: boolean;
}

export type SimulationView =
  | {
      readonly status: "ok";
      readonly control: string;
      readonly deployClock: string;
      readonly overrideClock: string | null;
      readonly report: SuiteReport;
      readonly rows: readonly VectorRow[];
      readonly flipped: number;
    }
  | {
      readonly status: "no-bundle";
      readonly control: string;
      readonly deployClock: string;
      readonly errors: readonly Diagnostic[];
    }
  | {
      readonly status: "bridge-error";
      readonly control: string;
      readonly deployClock: string;
      readonly message: string;
    };

/** The suite's reference (deploy) clock: the earliest vector `nowUtc`. */
export function suiteDeployClock(suite: ConformanceSuite): string {
  const clocks = suite.vectors.map((v) => v.nowUtc).sort();
  return clocks[0] ?? "2026-12-02T00:00:00Z";
}

export function overrideVectorClocks(suite: ConformanceSuite, nowUtc: string): ConformanceSuite {
  return { ...suite, vectors: suite.vectors.map((vector) => ({ ...vector, nowUtc })) };
}

export function runSimulation(engine: PolyscriptEngine, request: SimulationRequest): SimulationView {
  const { suite } = request;
  const deployClock = suiteDeployClock(suite);
  const compiled =
    request.reuse && request.reuse.nowUtc === deployClock
      ? request.reuse.output
      : engine.compile({ specJson: request.specJson, nowUtc: deployClock, repack: request.repack });

  if (!compiled.ok) {
    return { status: "bridge-error", control: suite.control, deployClock, message: compiled.error.message };
  }
  const bundle = compiled.value.bundle;
  if (!bundle) {
    return {
      status: "no-bundle",
      control: suite.control,
      deployClock,
      errors: compiled.value.diagnostics.filter((d) => d.severity === "error"),
    };
  }

  const effectiveSuite =
    request.overrideClock === null ? suite : overrideVectorClocks(suite, request.overrideClock);
  const simulated = engine.simulate(bundle, JSON.stringify(effectiveSuite));
  if (!simulated.ok) {
    return { status: "bridge-error", control: suite.control, deployClock, message: simulated.error.message };
  }

  const byId = new Map(simulated.value.results.map((r) => [r.vectorId, r]));
  let flipped = 0;
  const rows = suite.vectors.map((vector): VectorRow => {
    const result = byId.get(vector.id);
    const effectiveClock = request.overrideClock ?? vector.nowUtc;
    const clockOverridden = effectiveClock !== vector.nowUtc;
    const flippedByClock = clockOverridden && result !== undefined && !result.passed;
    if (flippedByClock) {
      flipped += 1;
    }
    return { vector, result, effectiveClock, clockOverridden, flippedByClock };
  });

  return {
    status: "ok",
    control: suite.control,
    deployClock,
    overrideClock: request.overrideClock,
    report: simulated.value,
    rows,
    flipped,
  };
}
