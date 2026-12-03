/**
 * Builds the static playground into `packages/playground/public/` (gitignored),
 * or into a custom `--out <dir>` directory (also copying `wasm/poly_wasm*` for
 * standalone static hosting such as shart.cloud or GitHub Pages):
 *
 *   <out>/index.html, <out>/styles.css       <- src/
 *   <out>/assets/app.js                      <- Bun.build(src/app.ts), browser target
 *   <out>/data/schema-pack.v1.json           <- schemas/snapshots/
 *   <out>/data/conformance/*.json            <- conformance/
 *   <out>/wasm/*                             <- `make wasm-build` (copied when exporting)
 *
 * Flags:
 *   --out <dir>   Export complete standalone bundle to <dir> (absolute or relative to CWD)
 *   --minify      Minify app.js for production hosting
 */

import { copyFile, mkdir, readdir, rm, stat } from "node:fs/promises";
import path from "node:path";

const PKG_DIR = path.resolve(import.meta.dir, "..");
const REPO_ROOT = path.resolve(PKG_DIR, "../..");
const SRC_DIR = path.join(PKG_DIR, "src");
const DEFAULT_PUBLIC_DIR = path.join(PKG_DIR, "public");
const SOURCE_WASM_DIR = path.join(DEFAULT_PUBLIC_DIR, "wasm");

function parseArgs(argv: readonly string[]): { outDir: string; minify: boolean; isExport: boolean } {
  let outArg: string | undefined;
  let minify = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--minify") {
      minify = true;
    } else if (arg === "--out") {
      const next = argv[i + 1];
      if (!next) {
        console.error("error: --out requires a directory path");
        process.exit(2);
      }
      outArg = next;
      i += 1;
    } else {
      console.error(`error: unknown argument ${arg}`);
      process.exit(2);
    }
  }
  const outDir = outArg ? path.resolve(process.cwd(), outArg) : DEFAULT_PUBLIC_DIR;
  const isExport = path.resolve(outDir) !== path.resolve(DEFAULT_PUBLIC_DIR);
  return { outDir, minify, isExport };
}

const { outDir: PUBLIC_DIR, minify, isExport } = parseArgs(process.argv.slice(2));
const ASSETS_DIR = path.join(PUBLIC_DIR, "assets");
const DATA_DIR = path.join(PUBLIC_DIR, "data");
const WASM_DIR = path.join(PUBLIC_DIR, "wasm");
const WASM_FILE = path.join(SOURCE_WASM_DIR, "poly_wasm_bg.wasm");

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
if (isExport) {
  await rm(WASM_DIR, { recursive: true, force: true });
}

const result = await Bun.build({
  entrypoints: [path.join(SRC_DIR, "app.ts")],
  outdir: ASSETS_DIR,
  target: "browser",
  minify,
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

if (isExport) {
  if (!(await exists(WASM_FILE))) {
    console.error("error: poly_wasm_bg.wasm is missing — run `make wasm-build` before exporting.");
    process.exit(1);
  }
  const wasmFiles = (await readdir(SOURCE_WASM_DIR)).filter(
    (f) => f === "poly_wasm.js" || f === "poly_wasm_bg.wasm",
  );
  for (const file of wasmFiles) {
    await copyInto(path.join(SOURCE_WASM_DIR, file), path.join(WASM_DIR, file));
  }
}

const rel = (p: string): string => {
  const r = path.relative(REPO_ROOT, p);
  return r.startsWith("..") ? p : r;
};
for (const output of result.outputs) {
  console.log(`  ${rel(output.path).padEnd(56)} ${(output.size / 1024).toFixed(1).padStart(8)} KiB`);
}
console.log(`  ${rel(path.join(PUBLIC_DIR, "index.html")).padEnd(56)}   + styles.css`);
console.log(`  ${rel(path.join(DATA_DIR, "schema-pack.v1.json")).padEnd(56)}   + ${suites.length} conformance suites`);
if (isExport) {
  console.log(`  ${rel(path.join(WASM_DIR, "poly_wasm_bg.wasm")).padEnd(56)}   + poly_wasm.js`);
} else if (!(await exists(WASM_FILE))) {
  console.warn(`  ! ${rel(WASM_FILE)} is missing — run \`make wasm-build\` before serving.`);
}
console.log(`Built playground in ${(performance.now() - started).toFixed(0)} ms -> ${rel(PUBLIC_DIR)}/`);
