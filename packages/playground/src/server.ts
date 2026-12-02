/**
 * Tiny static file server for the built playground (`public/`). No framework, no proxying:
 * exact MIME types (notably `application/wasm`, required for streaming instantiation) and a
 * path-traversal guard.
 */

import path from "node:path";

export const DEFAULT_PORT = 4173;

export const MIME_TYPES: Readonly<Record<string, string>> = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".ts": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
});

export function mimeTypeFor(filePath: string): string {
  return MIME_TYPES[path.extname(filePath).toLowerCase()] ?? "application/octet-stream";
}

export const PUBLIC_DIR = path.resolve(import.meta.dir, "../public");

/** Resolves a request to a file under `root`, or `null` for anything escaping it. */
export function resolveStaticPath(root: string, pathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) {
    return null;
  }
  const relative = decoded.endsWith("/") ? `${decoded}index.html` : decoded;
  const resolved = path.resolve(root, `.${path.posix.normalize(`/${relative}`)}`);
  const rootWithSep = root.endsWith(path.sep) ? root : `${root}${path.sep}`;
  return resolved === root || resolved.startsWith(rootWithSep) ? resolved : null;
}

export function createStaticHandler(root: string = PUBLIC_DIR): (request: Request) => Promise<Response> {
  return async (request) => {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const filePath = resolveStaticPath(root, new URL(request.url).pathname);
    if (filePath === null) {
      return new Response("Forbidden", { status: 403 });
    }
    const file = Bun.file(filePath);
    if (!(await file.exists())) {
      return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    return new Response(request.method === "HEAD" ? null : file, {
      headers: {
        "content-type": mimeTypeFor(filePath),
        "cache-control": "no-cache",
      },
    });
  };
}

function resolvePort(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === "") {
    return DEFAULT_PORT;
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`POLYSCRIPT_PLAYGROUND_PORT must be an integer in 0..65535, got ${JSON.stringify(raw)}`);
  }
  return port;
}

if (import.meta.main) {
  const indexFile = Bun.file(path.join(PUBLIC_DIR, "index.html"));
  if (!(await indexFile.exists())) {
    console.error("public/index.html not found — run `make playground-build` (or `bun run --cwd packages/playground build`) first.");
    process.exit(1);
  }
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: resolvePort(process.env.POLYSCRIPT_PLAYGROUND_PORT),
    fetch: createStaticHandler(PUBLIC_DIR),
  });
  console.log(`Polyscript playground  ->  http://127.0.0.1:${server.port}`);
}
