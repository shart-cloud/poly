/**
 * Builds the static playground into `packages/playground/public/` (gitignored):
 *
 *   public/index.html, public/styles.css     <- src/
 *   public/assets/app.js                     <- Bun.build(src/app.ts), browser target
 *   public/data/schema-pack.v1.json          <- schemas/snapshots/
 *   public/data/conformance/*.json           <- conformance/
 *   public/wasm/*                            <- `make wasm-build` (wasm-pack); never touched here
 *
 * The WASM glue is loaded at runtime via `import("/wasm/polyscript_wasm.js")`, so the bundle
 * never inlines or rewrites the real `wasm-pack` output.
 */

import { copyFile, mkdir, readdir, rm, stat } from "node:fs/promises";
import path from "node:path";

const PKG_DIR = path.resolve(import.meta.dir, "..");
const REPO_ROOT = path.resolve(PKG_DIR, "../..");
const SRC_DIR = path.join(PKG_DIR, "src");
const PUBLIC_DIR = path.join(PKG_DIR, "public");
const ASSETS_DIR = path.join(PUBLIC_DIR, "assets");
const DATA_DIR = path.join(PUBLIC_DIR, "data");
const WASM_FILE = path.join(PUBLIC_DIR, "wasm", "polyscript_wasm_bg.wasm");

async function exists(file: string): Promise<boolean> {
  try {
    await stat(file);
    return true;
  } catch {
    return false;
  }
}

async function copyInto(from: string, to: string): Promise<void> {
  await mkdir(path.dirname(to), { recursive: true });
  await copyFile(from, to);
}

const started = performance.now();

// Clean only what this script owns; `public/wasm/` belongs to `make wasm-build`.
await rm(ASSETS_DIR, { recursive: true, force: true });
await rm(DATA_DIR, { recursive: true, force: true });

const result = await Bun.build({
  entrypoints: [path.join(SRC_DIR, "app.ts")],
  outdir: ASSETS_DIR,
  target: "browser",
  minify: false,
});
if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}
for (const log of result.logs) {
  console.warn(log);
}

await copyInto(path.join(SRC_DIR, "index.html"), path.join(PUBLIC_DIR, "index.html"));
await copyInto(path.join(SRC_DIR, "styles.css"), path.join(PUBLIC_DIR, "styles.css"));
await copyInto(
  path.join(REPO_ROOT, "schemas/snapshots/schema-pack.v1.json"),
  path.join(DATA_DIR, "schema-pack.v1.json"),
);
const suites = (await readdir(path.join(REPO_ROOT, "conformance"))).filter((f) => f.endsWith(".json")).sort();
for (const suite of suites) {
  await copyInto(path.join(REPO_ROOT, "conformance", suite), path.join(DATA_DIR, "conformance", suite));
}

const rel = (p: string): string => path.relative(REPO_ROOT, p);
for (const output of result.outputs) {
  console.log(`  ${rel(output.path).padEnd(56)} ${(output.size / 1024).toFixed(1).padStart(8)} KiB`);
}
console.log(`  ${rel(path.join(PUBLIC_DIR, "index.html")).padEnd(56)}   + styles.css`);
console.log(`  ${rel(path.join(DATA_DIR, "schema-pack.v1.json")).padEnd(56)}   + ${suites.length} conformance suites`);
if (!(await exists(WASM_FILE))) {
  console.warn(`  ! ${rel(WASM_FILE)} is missing — run \`make wasm-build\` before serving.`);
}
console.log(`Built playground in ${(performance.now() - started).toFixed(0)} ms -> ${rel(PUBLIC_DIR)}/`);
