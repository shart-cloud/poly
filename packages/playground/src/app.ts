/**
 * Playground controller: owns the DOM, editor behaviour, and the compile -> emit -> simulate
 * loop. Every compiler result comes from the real `poly_wasm` exports; this file only
 * routes strings between the editor, the WASM bridge, and the pure renderers in `render.ts`.
 */

import { evaluateDslInBrowser, type DslLocation } from "./dsl-runner.ts";
import {
  DEFAULT_WARN_BUDGET_PCT,
  DEFAULT_WARN_EXPIRING_DAYS,
  loadWasmInBrowser,
  PolyEngine,
  type BridgeResult,
} from "./engine.ts";
import { CONFORMANCE_SUITES, DEFAULT_PRESET_ID, findPreset, PRESETS, type Preset } from "./presets.ts";
import {
  checkStatus,
  escapeHtml,
  IMPORT_SAMPLES,
  IMPORT_SOURCES,
  renderAws,
  renderAzureGcp,
  renderCheck,
  renderDiff,
  renderImport,
  renderOverview,
  renderSimulation,
  renderTerraform,
  summarizeImport,
  terraformText,
  type ImportSource,
  type TerraformCloud,
} from "./render.ts";
import { runSimulation, type SimulationView } from "./simulator.ts";
import type { CompileOutput, ConformanceSuite, ImportBridgeOutput, PolicyBundle, TerraformOutput } from "./types.ts";

const SUITE_FILES = CONFORMANCE_SUITES;

const AUTO_COMPILE_DELAY_MS = 350;
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`playground markup is missing #${id}`);
  }
  return el;
}

function input(id: string): HTMLInputElement {
  return $(id) as HTMLInputElement;
}

function select(id: string): HTMLSelectElement {
  return $(id) as HTMLSelectElement;
}

const els = {
  badge: $("wasm-badge"),
  preset: select("preset"),
  clock: input("clock"),
  repack: input("repack"),
  balance: input("balance"),
  compile: $("compile") as HTMLButtonElement,
  shortcut: $("shortcut"),
  status: $("compile-status"),
  fileName: $("file-name"),
  summary: $("preset-summary"),
  cursor: $("cursor-pos"),
  reset: $("reset") as HTMLButtonElement,
  gutter: $("gutter"),
  source: $("source") as HTMLTextAreaElement,
  evalError: $("eval-error"),
  overview: $("panel-overview"),
  aws: $("panel-aws"),
  azureGcp: $("panel-azure-gcp"),
  terraform: $("panel-terraform"),
  simulator: $("panel-simulator"),
  suite: select("suite"),
  override: input("override-clock"),
  badgeOverview: $("badge-overview"),
  badgeAws: $("badge-aws"),
  badgeAzureGcp: $("badge-azure-gcp"),
  badgeSimulator: $("badge-simulator"),
  check: $("panel-check"),
  diff: $("panel-diff"),
  importPanel: $("panel-import"),
  badgeCheck: $("badge-check"),
  badgeDiff: $("badge-diff"),
  badgeImport: $("badge-import"),
  setBaseline: $("set-baseline") as HTMLButtonElement,
  resetBaseline: $("reset-baseline") as HTMLButtonElement,
  importSource: select("import-source"),
  importName: input("import-name"),
  importDoc: $("import-doc") as HTMLTextAreaElement,
  importSamples: $("import-samples"),
  importRun: $("import-run") as HTMLButtonElement,
};

/** Bundle the Diff tab compares live edits against. */
interface Baseline {
  readonly bundle: PolicyBundle;
  readonly label: string;
}

interface State {
  engine: PolyEngine | null;
  suites: Map<string, ConformanceSuite>;
  /** Raw suite JSON as fetched, passed verbatim to `diff_json` for behavioral flips. */
  suiteJson: Map<string, string>;
  preset: Preset;
  /** Per-preset edits survive switching presets back and forth. */
  drafts: Map<string, string>;
  terraformCloud: TerraformCloud;
  terraform: TerraformOutput | null;
  errorLine: number | null;
  timer: ReturnType<typeof setTimeout> | null;
  /** Bundle from the most recent successful compile (`null` when it failed closed). */
  lastBundle: PolicyBundle | null;
  baseline: Baseline | null;
  /** Why there is no baseline (shown on the Diff tab). */
  baselineNote: string;
  importOutput: ImportBridgeOutput | null;
  importLoaded: boolean;
}

const state: State = {
  engine: null,
  suites: new Map(),
  suiteJson: new Map(),
  preset: findPreset(DEFAULT_PRESET_ID) ?? (PRESETS[0] as Preset),
  drafts: new Map(),
  terraformCloud: "aws",
  terraform: null,
  errorLine: null,
  timer: null,
  lastBundle: null,
  baseline: null,
  baselineNote: "Load a preset to snapshot a baseline bundle.",
  importOutput: null,
  importLoaded: false,
};

// ---------------------------------------------------------------------------------- editor

function renderGutter(): void {
  const lineCount = els.source.value.split("\n").length;
  let html = "";
  for (let i = 1; i <= lineCount; i += 1) {
    html += i === state.errorLine ? `<span class="is-error">${i}</span>\n` : `${i}\n`;
  }
  els.gutter.innerHTML = html;
  els.gutter.scrollTop = els.source.scrollTop;
}

function updateCursor(): void {
  const before = els.source.value.slice(0, els.source.selectionStart);
  const line = before.split("\n").length;
  const col = before.length - before.lastIndexOf("\n");
  els.cursor.textContent = `Ln ${line}, Col ${col}`;
}

/** Inserts text at the selection, keeping the browser undo stack where supported. */
function insertText(text: string): void {
  els.source.focus();
  // `execCommand("insertText")` is the only API that preserves native undo in a textarea.
  const inserted = typeof document.execCommand === "function" && document.execCommand("insertText", false, text);
  if (!inserted) {
    els.source.setRangeText(text, els.source.selectionStart, els.source.selectionEnd, "end");
    els.source.dispatchEvent(new Event("input"));
  }
}

function indentSelection(outdent: boolean): void {
  const ta = els.source;
  const { value, selectionStart, selectionEnd } = ta;
  const multiLine = value.slice(selectionStart, selectionEnd).includes("\n");
  if (!outdent && !multiLine) {
    insertText("  ");
    return;
  }
  const blockStart = value.lastIndexOf("\n", selectionStart - 1) + 1;
  const block = value.slice(blockStart, selectionEnd);
  const lines = block.split("\n");
  const changed = lines.map((line) => (outdent ? line.replace(/^ {1,2}/, "") : `  ${line}`)).join("\n");
  ta.setSelectionRange(blockStart, selectionEnd);
  insertText(changed);
  ta.setSelectionRange(blockStart, blockStart + changed.length);
}

function goTo(loc: DslLocation): void {
  const lines = els.source.value.split("\n");
  let offset = 0;
  for (let i = 0; i < loc.line - 1 && i < lines.length; i += 1) {
    offset += (lines[i]?.length ?? 0) + 1;
  }
  offset += Math.max(0, loc.col - 1);
  els.source.focus();
  els.source.setSelectionRange(offset, offset);
  const lineHeight = parseFloat(getComputedStyle(els.source).lineHeight) || 20;
  els.source.scrollTop = Math.max(0, (loc.line - 5) * lineHeight);
  renderGutter();
  updateCursor();
}

function onEditorKeyDown(event: KeyboardEvent): void {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    compileNow();
    return;
  }
  if (event.key === "Tab" && !event.metaKey && !event.ctrlKey && !event.altKey) {
    event.preventDefault();
    indentSelection(event.shiftKey);
    return;
  }
  if (event.key === "Enter" && !event.shiftKey && !event.metaKey && !event.ctrlKey) {
    const { value, selectionStart } = els.source;
    const lineStart = value.lastIndexOf("\n", selectionStart - 1) + 1;
    const indent = /^[ \t]*/.exec(value.slice(lineStart, selectionStart))?.[0] ?? "";
    const prevChar = value.slice(0, selectionStart).trimEnd().slice(-1);
    const extra = prevChar === "{" || prevChar === "[" || prevChar === "(" ? "  " : "";
    event.preventDefault();
    insertText(`\n${indent}${extra}`);
  }
}

// ------------------------------------------------------------------------------- compile loop

function scheduleCompile(): void {
  if (state.timer !== null) {
    clearTimeout(state.timer);
  }
  state.timer = setTimeout(compileNow, AUTO_COMPILE_DELAY_MS);
}

function setBadge(el: HTMLElement, text: string, tone: "ok" | "warn" | "bad" | ""): void {
  el.textContent = text;
  el.className = `tab__badge${tone ? ` is-${tone}` : ""}`;
}

function showEvalError(message: string | null, line: number | null): void {
  state.errorLine = line;
  if (message === null) {
    els.evalError.hidden = true;
    els.evalError.textContent = "";
  } else {
    els.evalError.hidden = false;
    els.evalError.textContent = message;
  }
  renderGutter();
}

function currentClock(): string {
  return els.clock.value.trim();
}

function syncClockButtons(): void {
  const clock = currentClock();
  els.clock.classList.toggle("is-invalid", !RFC3339_UTC.test(clock));
  for (const btn of document.querySelectorAll<HTMLButtonElement>("[data-clock]")) {
    btn.classList.toggle("is-active", btn.dataset.clock === clock);
  }
}

function renderTerraformPanel(bridgeError?: string): void {
  els.terraform.innerHTML = renderTerraform(state.terraform, state.terraformCloud, bridgeError);
}

function renderBundleTabs(output: CompileOutput): void {
  const bundle: PolicyBundle | null = output.bundle ?? null;
  els.aws.innerHTML = renderAws(bundle);
  els.azureGcp.innerHTML = renderAzureGcp(bundle);

  const errors = output.diagnostics.filter((d) => d.severity === "error").length;
  const warnings = output.diagnostics.length - errors;
  if (errors > 0) {
    setBadge(els.badgeOverview, `${errors} error${errors === 1 ? "" : "s"}`, "bad");
  } else if (warnings > 0) {
    setBadge(els.badgeOverview, `${warnings} warn`, "warn");
  } else {
    setBadge(els.badgeOverview, "ok", "ok");
  }
  setBadge(
    els.badgeAws,
    bundle ? String((bundle.aws.scps?.length ?? 0) + (bundle.aws.rcps?.length ?? 0)) : "",
    "",
  );
  setBadge(
    els.badgeAzureGcp,
    bundle
      ? String(
          (bundle.azure.customDefinitions?.length ?? 0) +
            (bundle.azure.initiatives?.length ?? 0) +
            (bundle.azure.assignments?.length ?? 0) +
            (bundle.azure.exemptions?.length ?? 0) +
            (bundle.gcp.customConstraints?.length ?? 0) +
            (bundle.gcp.orgPolicies?.length ?? 0),
        )
      : "",
    "",
  );

  state.terraform = null;
  if (bundle && state.engine) {
    const tf = state.engine.emitTerraform(bundle);
    if (tf.ok) {
      state.terraform = tf.value;
      renderTerraformPanel();
    } else {
      renderTerraformPanel(tf.error.message);
    }
  } else {
    renderTerraformPanel();
  }
}

function renderSimulatorPanel(view: SimulationView | null, note?: string): void {
  els.simulator.innerHTML = renderSimulation(view, note);
  if (view?.status === "ok") {
    const { passed, total } = view.report;
    setBadge(els.badgeSimulator, `${passed}/${total}`, passed === total ? "ok" : view.flipped === view.report.failed ? "warn" : "bad");
  } else if (view) {
    setBadge(els.badgeSimulator, "—", "bad");
  } else {
    setBadge(els.badgeSimulator, "", "");
  }
}

function simulate(specJson: string, compiled: BridgeResult<CompileOutput>, nowUtc: string): void {
  const engine = state.engine;
  const suiteName = els.suite.value;
  const suite = state.suites.get(suiteName);
  if (!engine || !suite) {
    renderSimulatorPanel(
      null,
      suiteName ? `Conformance suite ${suiteName} is not loaded.` : "This preset has no paired conformance suite — pick one above.",
    );
    return;
  }
  const view = runSimulation(engine, {
    specJson,
    suite,
    repack: els.repack.checked,
    overrideClock: els.override.checked ? nowUtc : null,
    reuse: { nowUtc, output: compiled },
  });
  renderSimulatorPanel(view);
}

// ------------------------------------------------------------------------------- workbench

function renderCheckPanel(specJson: string, bundle: PolicyBundle | null, nowUtc: string): void {
  const engine = state.engine;
  if (!engine) {
    return;
  }
  const result = engine.check(specJson, bundle, nowUtc, DEFAULT_WARN_EXPIRING_DAYS, DEFAULT_WARN_BUDGET_PCT);
  els.check.innerHTML = renderCheck({
    output: result.ok ? result.value : null,
    balance: els.balance.checked,
    bundleAvailable: bundle !== null,
    bridgeError: result.ok ? undefined : `${result.error.argument}: ${result.error.message}`,
  });
  if (result.ok) {
    const status = checkStatus(result.value);
    setBadge(els.badgeCheck, status, status === "PASS" ? "ok" : status === "WARN" ? "warn" : "bad");
  } else {
    setBadge(els.badgeCheck, "—", "bad");
  }
}

function renderDiffPanel(current: PolicyBundle | null): void {
  const engine = state.engine;
  if (!engine) {
    return;
  }
  const suiteName = els.suite.value;
  const suiteJson = state.suiteJson.get(suiteName) ?? "";
  const base = {
    baselineLabel: state.baseline?.label ?? null,
    suiteLabel: suiteJson ? suiteName : null,
  };
  if (!state.baseline) {
    els.diff.innerHTML = renderDiff({ ...base, output: null, note: state.baselineNote });
    setBadge(els.badgeDiff, "", "");
    return;
  }
  if (!current) {
    els.diff.innerHTML = renderDiff({
      ...base,
      output: null,
      note: "The current edit fails closed — there is no PolicyBundle to diff. Fix the error diagnostics on the Overview tab.",
    });
    setBadge(els.badgeDiff, "—", "bad");
    return;
  }
  const result = engine.diff(state.baseline.bundle, current, suiteJson);
  if (!result.ok) {
    els.diff.innerHTML = renderDiff({ ...base, output: null, bridgeError: `${result.error.argument}: ${result.error.message}` });
    setBadge(els.badgeDiff, "—", "bad");
    return;
  }
  els.diff.innerHTML = renderDiff({ ...base, output: result.value });
  const { diff } = result.value;
  const regressions = diff.behaviorFlips.filter((f) => f.regression).length;
  const changed = diff.summary.added + diff.summary.removed + diff.summary.modified + diff.summary.coverageChanged;
  if (regressions > 0) {
    setBadge(els.badgeDiff, `${regressions} regress`, "bad");
  } else if (diff.hasChanges || diff.behaviorFlips.length > 0) {
    setBadge(els.badgeDiff, `Δ ${changed}`, "warn");
  } else {
    setBadge(els.badgeDiff, "", "");
  }
}

/** Compile the pristine preset source with the current toolbar options and keep its bundle. */
function snapshotPresetBaseline(): void {
  const engine = state.engine;
  if (!engine) {
    return;
  }
  const preset = state.preset;
  const nowUtc = currentClock();
  state.baseline = null;
  const evaluated = evaluateDslInBrowser(preset.source, { fileName: preset.fileName });
  if (!evaluated.ok) {
    state.baselineNote = `Preset ${preset.id} does not evaluate, so there is no baseline. Click Set Baseline once your edit compiles.`;
    return;
  }
  const compiled = engine.compile({
    specJson: evaluated.specJson,
    nowUtc,
    repack: els.repack.checked,
    balance: els.balance.checked,
  });
  const bundle = compiled.ok ? (compiled.value.bundle ?? null) : null;
  if (!bundle) {
    state.baselineNote = `Preset ${preset.id} fails closed at ${nowUtc}, so there is no baseline bundle. Fix the errors, then click Set Baseline.`;
    return;
  }
  const flags = [els.repack.checked ? "--repack" : "", els.balance.checked ? "--balance" : ""].filter(Boolean).join(" ");
  state.baseline = { bundle, label: `preset ${preset.id} @ ${nowUtc}${flags ? ` ${flags}` : ""}` };
}

function setManualBaseline(): void {
  if (!state.lastBundle) {
    state.baseline = null;
    state.baselineNote = "The current edit fails closed — there is no PolicyBundle to snapshot. Fix the errors, then click Set Baseline.";
  } else {
    const time = new Date().toISOString().slice(11, 19);
    state.baseline = { bundle: state.lastBundle, label: `snapshot of your edit at ${time} UTC (clock ${currentClock()})` };
  }
  renderDiffPanel(state.lastBundle);
}

function populateImportSamples(): void {
  els.importSamples.innerHTML = IMPORT_SAMPLES.map(
    (sample) =>
      `<button type="button" class="btn btn--seg" data-import-sample="${escapeHtml(sample.id)}" title="${escapeHtml(
        `${IMPORT_SOURCES[sample.source].label} · ${sample.name}`,
      )}">${escapeHtml(sample.label)}</button>`,
  ).join("");
}

function renderImportPanel(bridgeError?: string): void {
  els.importPanel.innerHTML = renderImport({
    output: state.importOutput,
    bridgeError,
    loaded: state.importLoaded,
  });
  if (bridgeError) {
    setBadge(els.badgeImport, "—", "bad");
  } else if (state.importOutput) {
    const view = summarizeImport(state.importOutput);
    if (view.errors > 0) {
      setBadge(els.badgeImport, `${view.errors} err`, "bad");
    } else if (view.warnings > 0) {
      setBadge(els.badgeImport, `${view.warnings} warn`, "warn");
    } else {
      setBadge(els.badgeImport, "ok", "ok");
    }
  } else {
    setBadge(els.badgeImport, "", "");
  }
}

function currentImportSource(): ImportSource {
  const value = els.importSource.value;
  return value in IMPORT_SOURCES ? (value as ImportSource) : "aws-scp";
}

function importDocumentName(): string {
  return els.importName.value.trim() || "legacy-policy.json";
}

function runImport(): void {
  const engine = state.engine;
  if (!engine) {
    return;
  }
  state.importLoaded = false;
  const documentJson = els.importDoc.value;
  if (!documentJson.trim()) {
    state.importOutput = null;
    renderImportPanel();
    return;
  }
  const target = IMPORT_SOURCES[currentImportSource()];
  const result = engine.importCloud(target.cloud, importDocumentName(), documentJson, target.isRcp);
  state.importOutput = result.ok ? result.value : null;
  renderImportPanel(result.ok ? undefined : `${result.error.argument}: ${result.error.message}`);
}

function loadImportSample(id: string): void {
  const sample = IMPORT_SAMPLES.find((s) => s.id === id);
  if (!sample) {
    return;
  }
  els.importSource.value = sample.source;
  els.importName.value = sample.name;
  els.importDoc.value = sample.documentJson;
  runImport();
}

/** Replace the editor with the generated `@poly/dsl`, compile it, and re-baseline the Diff tab on it. */
function loadImportIntoEditor(): void {
  const output = state.importOutput;
  const source = output?.report.generatedTs ?? "";
  if (!output || !source.trim()) {
    return;
  }
  els.source.value = source;
  els.source.scrollTop = 0;
  els.summary.textContent = `Imported from ${importDocumentName()} via poly import ${output.cloud} — Reset restores the preset.`;
  renderGutter();
  updateCursor();
  state.importLoaded = true;
  renderImportPanel();
  compileNow();
  if (state.lastBundle) {
    state.baseline = { bundle: state.lastBundle, label: `imported ${output.cloud} policy (${importDocumentName()})` };
    renderDiffPanel(state.lastBundle);
  }
}

function compileNow(): void {
  if (state.timer !== null) {
    clearTimeout(state.timer);
    state.timer = null;
  }
  const engine = state.engine;
  if (!engine) {
    return;
  }
  syncClockButtons();
  const source = els.source.value;
  state.drafts.set(state.preset.id, source);

  const started = performance.now();
  const evaluated = evaluateDslInBrowser(source, { fileName: state.preset.fileName });
  if (!evaluated.ok) {
    showEvalError(evaluated.error, evaluated.location?.line ?? null);
    els.status.textContent = `${evaluated.phase} error · showing last result`;
    els.status.className = "status t-bad";
    return;
  }
  showEvalError(null, null);

  const nowUtc = currentClock();
  const compileStarted = performance.now();
  const compiled = engine.compile({
    specJson: evaluated.specJson,
    nowUtc,
    repack: els.repack.checked,
    balance: els.balance.checked,
  });
  const compileMs = performance.now() - compileStarted;

  if (!compiled.ok) {
    els.overview.innerHTML = `<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">bridge error</span> <span class="diag__code">[${escapeHtml(compiled.error.kind)}]</span></div><p class="diag__msg">${escapeHtml(`${compiled.error.argument}: ${compiled.error.message}`)}</p></div>`;
    els.status.textContent = "bridge error";
    els.status.className = "status t-bad";
    return;
  }

  const output = compiled.value;
  state.lastBundle = output.bundle ?? null;
  els.overview.innerHTML = renderOverview({ output, specJson: evaluated.specJson, nowUtc, elapsedMs: compileMs });
  renderBundleTabs(output);
  simulate(evaluated.specJson, compiled, nowUtc);
  renderCheckPanel(evaluated.specJson, state.lastBundle, nowUtc);
  renderDiffPanel(state.lastBundle);

  const total = performance.now() - started;
  els.status.textContent = output.bundle
    ? `compiled · ${total.toFixed(0)} ms`
    : `failed closed · ${total.toFixed(0)} ms`;
  els.status.className = `status ${output.bundle ? "dim" : "t-bad"}`;
}

// ---------------------------------------------------------------------------------- presets

function loadPreset(preset: Preset, { keepDraft }: { keepDraft: boolean }): void {
  state.preset = preset;
  els.preset.value = preset.id;
  els.fileName.textContent = preset.fileName;
  els.summary.textContent = preset.summary;
  els.source.value = keepDraft ? (state.drafts.get(preset.id) ?? preset.source) : preset.source;
  if (!keepDraft) {
    state.drafts.delete(preset.id);
  }
  els.suite.value = preset.conformance ?? "";
  els.source.scrollTop = 0;
  if (location.hash.slice(1) !== preset.id) {
    history.replaceState(null, "", `#${preset.id}`);
  }
  renderGutter();
  updateCursor();
  snapshotPresetBaseline();
  compileNow();
}

function populateSelects(): void {
  els.preset.innerHTML = PRESETS.map(
    (p) => `<option value="${p.id}">${p.title}</option>`,
  ).join("");
  els.suite.innerHTML = [
    `<option value="">— none —</option>`,
    ...SUITE_FILES.map((f) => `<option value="${f}">${f.replace(/\.json$/, "")}</option>`),
  ].join("");
}

// ---------------------------------------------------------------------------------- wiring

function activateTab(name: string): void {
  for (const tab of document.querySelectorAll<HTMLElement>("[data-tab]")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
  }
  for (const panel of document.querySelectorAll<HTMLElement>("[data-panel]")) {
    panel.classList.toggle("is-active", panel.dataset.panel === name);
  }
}

function wireEvents(): void {
  els.source.addEventListener("input", () => {
    renderGutter();
    updateCursor();
    scheduleCompile();
  });
  els.source.addEventListener("scroll", () => {
    els.gutter.scrollTop = els.source.scrollTop;
  });
  els.source.addEventListener("keydown", onEditorKeyDown);
  for (const evt of ["keyup", "click", "select"] as const) {
    els.source.addEventListener(evt, updateCursor);
  }

  document.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter" && event.target !== els.source) {
      event.preventDefault();
      compileNow();
    }
  });

  els.compile.addEventListener("click", compileNow);
  els.preset.addEventListener("change", () => {
    const preset = findPreset(els.preset.value);
    if (preset) {
      loadPreset(preset, { keepDraft: true });
    }
  });
  els.reset.addEventListener("click", () => loadPreset(state.preset, { keepDraft: false }));
  els.clock.addEventListener("input", () => {
    syncClockButtons();
    scheduleCompile();
  });
  for (const btn of document.querySelectorAll<HTMLButtonElement>("[data-clock]")) {
    btn.addEventListener("click", () => {
      els.clock.value = btn.dataset.clock ?? "";
      compileNow();
    });
  }
  els.repack.addEventListener("change", compileNow);
  els.balance.addEventListener("change", compileNow);
  els.override.addEventListener("change", compileNow);
  els.suite.addEventListener("change", compileNow);
  els.setBaseline.addEventListener("click", setManualBaseline);
  els.resetBaseline.addEventListener("click", () => {
    snapshotPresetBaseline();
    renderDiffPanel(state.lastBundle);
  });
  els.importRun.addEventListener("click", runImport);
  els.importDoc.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      // Keep the global Ctrl/Cmd+Enter (compile) handler from also firing.
      event.preventDefault();
      event.stopPropagation();
      runImport();
    }
  });
  els.importSamples.addEventListener("click", (event) => {
    const btn = (event.target as HTMLElement).closest<HTMLElement>("[data-import-sample]");
    if (btn?.dataset.importSample) {
      loadImportSample(btn.dataset.importSample);
    }
  });

  document.querySelector(".tabs")?.addEventListener("click", (event) => {
    const tab = (event.target as HTMLElement).closest<HTMLElement>("[data-tab]");
    if (tab?.dataset.tab) {
      activateTab(tab.dataset.tab);
    }
  });

  document.querySelector(".panels")?.addEventListener("click", (event) => {
    const target = event.target as HTMLElement;
    const tfTab = target.closest<HTMLElement>("[data-tf]");
    if (tfTab?.dataset.tf) {
      state.terraformCloud = tfTab.dataset.tf as TerraformCloud;
      renderTerraformPanel();
      return;
    }
    const copy = target.closest<HTMLButtonElement>("[data-copy-tf]");
    if (copy && state.terraform) {
      const text = terraformText(state.terraform, copy.dataset.copyTf as TerraformCloud);
      if (text !== null) {
        void navigator.clipboard.writeText(text).then(
          () => {
            copy.textContent = "Copied";
            setTimeout(() => (copy.textContent = "Copy"), 1200);
          },
          () => {
            copy.textContent = "Copy failed";
          },
        );
      }
      return;
    }
    if (target.closest("[data-enable-balance]")) {
      els.balance.checked = true;
      compileNow();
      return;
    }
    if (target.closest("[data-import-load]")) {
      loadImportIntoEditor();
      return;
    }
    const goto = target.closest<HTMLElement>("[data-goto-line]");
    if (goto) {
      goTo({ line: Number(goto.dataset.gotoLine), col: Number(goto.dataset.gotoCol ?? 1) });
    }
  });

  window.addEventListener("hashchange", () => {
    const preset = findPreset(location.hash.slice(1));
    if (preset && preset.id !== state.preset.id) {
      loadPreset(preset, { keepDraft: true });
    }
  });
}

async function fetchText(url: string): Promise<string> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`GET ${url} -> ${res.status}`);
  }
  return res.text();
}

/** Shareable initial state: `?tab=simulator&clock=2027-06-02T00:00:00Z&override=1&repack=1&balance=1`. */
function applyUrlParams(params: URLSearchParams): void {
  const clock = params.get("clock");
  if (clock) {
    els.clock.value = clock;
  }
  els.override.checked = params.get("override") === "1";
  els.repack.checked = params.get("repack") === "1";
  els.balance.checked = params.get("balance") === "1";
  const tab = params.get("tab");
  if (tab && document.querySelector(`[data-tab="${CSS.escape(tab)}"]`)) {
    activateTab(tab);
  }
}

async function boot(): Promise<void> {
  populateSelects();
  populateImportSamples();
  wireEvents();
  els.shortcut.textContent = /Mac|iP(hone|ad)/.test(navigator.platform) ? "⌘ ↵" : "Ctrl ↵";
  const initial = findPreset(location.hash.slice(1)) ?? state.preset;
  state.preset = initial;
  els.preset.value = initial.id;
  els.fileName.textContent = initial.fileName;
  els.summary.textContent = initial.summary;
  els.source.value = initial.source;
  els.suite.value = initial.conformance ?? "";
  applyUrlParams(new URLSearchParams(location.search));
  renderGutter();
  syncClockButtons();

  try {
    const [wasm, schemaPack, ...suites] = await Promise.all([
      loadWasmInBrowser("./wasm/"),
      fetchText("./data/schema-pack.v1.json"),
      ...SUITE_FILES.map((f) => fetchText(`./data/conformance/${f}`)),
    ]);
    SUITE_FILES.forEach((file, i) => {
      const raw = suites[i];
      if (raw !== undefined) {
        state.suites.set(file, JSON.parse(raw) as ConformanceSuite);
        state.suiteJson.set(file, raw);
      }
    });
    state.engine = new PolyEngine(wasm, schemaPack);
    const versions = state.engine.versions();
    els.badge.textContent = `WASM · v${versions.poly}`;
    els.badge.title = JSON.stringify(versions, null, 2);
    els.badge.className = "badge badge--ready";
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    els.badge.textContent = "WASM · unavailable";
    els.badge.className = "badge badge--failed";
    els.overview.innerHTML = `<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">error</span> <span class="diag__code">[WASM_LOAD]</span></div><p class="diag__msg">Failed to load poly_wasm: ${escapeHtml(message)}</p><p class="diag__hint"><b>hint</b> Run <code>make wasm-build &amp;&amp; make playground-build</code>, then reload.</p></div>`;
    return;
  }
  loadPreset(initial, { keepDraft: true });
}

void boot();
