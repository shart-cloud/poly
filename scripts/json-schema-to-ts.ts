#!/usr/bin/env bun
/**
 * Deterministic, zero-dependency JSON Schema (schemars 0.8) -> TypeScript emitter.
 *
 * Usage: bun scripts/json-schema-to-ts.ts <input.schema.json> <output.ts>
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";

type JsonSchema = {
  $ref?: string;
  title?: string;
  description?: string;
  type?: string | string[];
  enum?: unknown[];
  const?: unknown;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema | JsonSchema[];
  oneOf?: JsonSchema[];
  anyOf?: JsonSchema[];
  allOf?: JsonSchema[];
  definitions?: Record<string, JsonSchema>;
  $defs?: Record<string, JsonSchema>;
};

const [inputPath, outputPath] = process.argv.slice(2);
if (!inputPath || !outputPath) {
  console.error("Usage: bun scripts/json-schema-to-ts.ts <input.schema.json> <output.ts>");
  process.exit(1);
}

const root = JSON.parse(readFileSync(inputPath, "utf8")) as JsonSchema;

function formatJsDoc(description: string | undefined, indent = ""): string {
  if (!description) return "";
  const lines = description
    .trim()
    .split("\n")
    .map((line) => `${indent} * ${line.replace(/\*\//g, "*\\/")}`);
  return `${indent}/**\n${lines.join("\n")}\n${indent} */\n`;
}

function refName(ref: string): string {
  const parts = ref.split("/");
  return parts[parts.length - 1] ?? "unknown";
}

function quoteProp(name: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) ? name : JSON.stringify(name);
}

function literalToTs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function schemaToTs(schema: JsonSchema | boolean, indent = ""): string {
  if (typeof schema === "boolean") {
    return schema ? "unknown" : "never";
  }

  if (schema.$ref) {
    return refName(schema.$ref);
  }

  if (schema.const !== undefined) {
    return literalToTs(schema.const);
  }

  if (schema.enum) {
    return schema.enum.map(literalToTs).join(" | ");
  }

  if (schema.oneOf && schema.oneOf.length > 0) {
    return schema.oneOf.map((s) => `(${schemaToTs(s, indent)})`).join(" | ");
  }

  if (schema.anyOf && schema.anyOf.length > 0) {
    return schema.anyOf.map((s) => `(${schemaToTs(s, indent)})`).join(" | ");
  }

  if (schema.allOf && schema.allOf.length > 0) {
    // Handle schemars pattern: allOf: [{ $ref: ... }] with sibling description/default
    if (schema.allOf.length === 1 && !schema.properties) {
      const only = schema.allOf[0];
      if (only) return schemaToTs(only, indent);
    }
    return schema.allOf.map((s) => `(${schemaToTs(s, indent)})`).join(" & ");
  }

  if (Array.isArray(schema.type)) {
    const types = schema.type.map((t) => {
      if (t === "null") return "null";
      return schemaToTs({ ...schema, type: t }, indent);
    });
    return Array.from(new Set(types)).join(" | ");
  }

  switch (schema.type) {
    case "string":
      return "string";
    case "integer":
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "null":
      return "null";
    case "array": {
      if (!schema.items) return "unknown[]";
      if (Array.isArray(schema.items)) {
        return `[${schema.items.map((it) => schemaToTs(it, indent)).join(", ")}]`;
      }
      return `Array<${schemaToTs(schema.items, indent)}>`;
    }
    case "object": {
      const hasProps = schema.properties && Object.keys(schema.properties).length > 0;
      if (!hasProps) {
        if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
          return `Record<string, ${schemaToTs(schema.additionalProperties, indent)}>`;
        }
        if (schema.additionalProperties === false) {
          return "Record<string, never>";
        }
        return "Record<string, unknown>";
      }
      return renderObjectBody(schema, indent);
    }
    default: {
      if (schema.properties) {
        return renderObjectBody(schema, indent);
      }
      return "unknown";
    }
  }
}

function renderObjectBody(schema: JsonSchema, indent: string): string {
  const required = new Set(schema.required ?? []);
  const props = schema.properties ?? {};
  const nextIndent = `${indent}  `;
  const lines: string[] = ["{"];

  for (const key of Object.keys(props).sort()) {
    const propSchema = props[key];
    if (!propSchema) continue;
    const isReq = required.has(key);
    const tsType = schemaToTs(propSchema, nextIndent);
    const doc = formatJsDoc(propSchema.description, nextIndent);
    if (doc) lines.push(doc.trimEnd());
    if (isReq) {
      lines.push(`${nextIndent}${quoteProp(key)}: ${tsType};`);
    } else {
      // Compatible with `exactOptionalPropertyTypes: true`
      const optType = tsType.includes("undefined") ? tsType : `${tsType} | undefined`;
      lines.push(`${nextIndent}${quoteProp(key)}?: ${optType};`);
    }
  }

  if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
    lines.push(
      `${nextIndent}[key: string]: ${schemaToTs(schema.additionalProperties, nextIndent)};`,
    );
  }

  lines.push(`${indent}}`);
  return lines.join("\n");
}

function renderTopLevel(name: string, schema: JsonSchema): string {
  const doc = formatJsDoc(schema.description);
  if (
    schema.type === "object" &&
    schema.properties &&
    Object.keys(schema.properties).length > 0 &&
    !schema.oneOf &&
    !schema.anyOf &&
    !schema.allOf
  ) {
    return `${doc}export interface ${name} ${renderObjectBody(schema, "")}\n`;
  }
  return `${doc}export type ${name} = ${schemaToTs(schema, "")};\n`;
}

const defs = root.definitions ?? root.$defs ?? {};
const rootName = root.title ?? "Root";

const chunks: string[] = [
  `/* AUTO-GENERATED by scripts/codegen.sh from ${basename(inputPath)} — DO NOT EDIT. */\n`,
  "/* eslint-disable */\n",
];

chunks.push(renderTopLevel(rootName, root));

for (const name of Object.keys(defs).sort()) {
  if (name === rootName) continue;
  const defSchema = defs[name];
  if (!defSchema) continue;
  chunks.push(renderTopLevel(name, defSchema));
}

mkdirSync(dirname(outputPath), { recursive: true });
writeFileSync(outputPath, `${chunks.join("\n")}`, "utf8");
