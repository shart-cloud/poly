import { afterAll, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { createStaticHandler, mimeTypeFor, resolveStaticPath } from "./server.ts";

const root = mkdtempSync(path.join(tmpdir(), "polyscript-playground-"));
mkdirSync(path.join(root, "wasm"));
writeFileSync(path.join(root, "index.html"), "<!doctype html><title>t</title>");
writeFileSync(path.join(root, "wasm", "polyscript_wasm_bg.wasm"), new Uint8Array([0, 97, 115, 109]));

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("static server", () => {
  it("maps exact MIME types, including application/wasm", () => {
    expect(mimeTypeFor("a/polyscript_wasm_bg.wasm")).toBe("application/wasm");
    expect(mimeTypeFor("assets/app.js")).toBe("application/javascript; charset=utf-8");
    expect(mimeTypeFor("index.html")).toBe("text/html; charset=utf-8");
    expect(mimeTypeFor("data/x.json")).toBe("application/json; charset=utf-8");
    expect(mimeTypeFor("styles.css")).toBe("text/css; charset=utf-8");
    expect(mimeTypeFor("blob.bin")).toBe("application/octet-stream");
  });

  it("refuses to resolve paths outside the public root", () => {
    expect(resolveStaticPath(root, "/")).toBe(path.join(root, "index.html"));
    expect(resolveStaticPath(root, "/../../etc/passwd")).toBe(path.join(root, "etc/passwd"));
    expect(resolveStaticPath(root, "/%2e%2e/%2e%2e/etc/passwd")).toBe(path.join(root, "etc/passwd"));
    expect(resolveStaticPath(root, "/%E0%A4%A")).toBeNull();
    expect(resolveStaticPath(root, "/a%00b")).toBeNull();
  });

  it("serves files with their MIME type and 404s / 405s otherwise", async () => {
    const handle = createStaticHandler(root);
    const index = await handle(new Request("http://127.0.0.1/"));
    expect(index.status).toBe(200);
    expect(index.headers.get("content-type")).toBe("text/html; charset=utf-8");

    const wasm = await handle(new Request("http://127.0.0.1/wasm/polyscript_wasm_bg.wasm"));
    expect(wasm.status).toBe(200);
    expect(wasm.headers.get("content-type")).toBe("application/wasm");
    expect(new Uint8Array(await wasm.arrayBuffer())).toEqual(new Uint8Array([0, 97, 115, 109]));

    expect((await handle(new Request("http://127.0.0.1/missing.js"))).status).toBe(404);
    expect((await handle(new Request("http://127.0.0.1/", { method: "POST" }))).status).toBe(405);
  });
});
