/**
 * Structural + referential validation of untrusted `policy-bundle.v1` JSON before any Pulumi
 * resource is declared. This checks the contract only; it never lowers or rewrites policy.
 */
import type { PolicyBundle } from "./generated/policy-bundle.ts";

export const POLICY_BUNDLE_VERSION = "policy-bundle.v1" as const;

export class PolicyBundleError extends Error {
  constructor(public readonly issues: ReadonlyArray<string>) {
    super(`Invalid PolicyBundle:\n  - ${issues.join("\n  - ")}`);
    this.name = "PolicyBundleError";
  }
}

type Obj = Record<string, unknown>;

const AWS_POLICY_TYPES = ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"] as const;
const ENFORCEMENT_MODES = ["Default", "DoNotEnforce"] as const;
const GCP_ACTION_TYPES = ["ALLOW", "DENY"] as const;
const CLOUDS = ["aws", "azure", "gcp"] as const;
const COVERAGE_STATUSES = ["enforced", "skipped", "failed"] as const;
const FIDELITIES = ["preventive_full", "preventive_partial", "unsupported"] as const;

class Checker {
  readonly issues: string[] = [];
  private readonly logicalIds = new Map<string, string>();

  fail(path: string, message: string): void {
    this.issues.push(`${path}: ${message}`);
  }

  obj(value: unknown, path: string): Obj | undefined {
    if (typeof value === "object" && value !== null && !Array.isArray(value)) return value as Obj;
    this.fail(path, "expected object");
    return undefined;
  }

  str(o: Obj, key: string, path: string): string | undefined {
    const v = o[key];
    if (typeof v === "string" && v.length > 0) return v;
    this.fail(`${path}.${key}`, "expected non-empty string");
    return undefined;
  }

  strs(o: Obj, keys: ReadonlyArray<string>, path: string): void {
    for (const key of keys) this.str(o, key, path);
  }

  oneOf<T extends string>(o: Obj, key: string, allowed: ReadonlyArray<T>, path: string): T | undefined {
    const v = o[key];
    if (typeof v === "string" && (allowed as ReadonlyArray<string>).includes(v)) return v as T;
    this.fail(`${path}.${key}`, `expected one of ${allowed.join(" | ")}`);
    return undefined;
  }

  strArray(o: Obj, key: string, path: string, optional = false): void {
    const v = o[key];
    if (optional && v === undefined) return;
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
      this.fail(`${path}.${key}`, "expected string[]");
    }
  }

  optBool(o: Obj, key: string, path: string, nullable = false): void {
    const v = o[key];
    if (v === undefined || typeof v === "boolean" || (nullable && v === null)) return;
    this.fail(`${path}.${key}`, nullable ? "expected boolean | null" : "expected boolean");
  }

  optRecordOfObjects(o: Obj, key: string, path: string): void {
    const v = o[key];
    if (v === undefined) return;
    const rec = this.obj(v, `${path}.${key}`);
    if (rec === undefined) return;
    for (const [k, entry] of Object.entries(rec)) this.obj(entry, `${path}.${key}.${k}`);
  }

  /** Iterates an optional array of objects, yielding each with its JSON path. */
  *items(o: Obj, key: string, path: string, optional = true): Generator<[Obj, string]> {
    const v = o[key];
    if (v === undefined && optional) return;
    if (!Array.isArray(v)) {
      this.fail(`${path}.${key}`, "expected array");
      return;
    }
    for (const [i, item] of v.entries()) {
      const itemPath = `${path}.${key}[${i}]`;
      const itemObj = this.obj(item, itemPath);
      if (itemObj !== undefined) yield [itemObj, itemPath];
    }
  }

  /** Registers a `StableLogicalId`, enforcing bundle-wide uniqueness. */
  logicalId(o: Obj, path: string): string | undefined {
    const id = this.str(o, "logicalId", path);
    if (id === undefined) return undefined;
    const prior = this.logicalIds.get(id);
    if (prior !== undefined) this.fail(`${path}.logicalId`, `duplicate '${id}' (first at ${prior})`);
    else this.logicalIds.set(id, path);
    return id;
  }
}

/**
 * Parses (if given a string) and validates a `policy-bundle.v1` document, returning it typed.
 * Throws `PolicyBundleError` listing every violation found.
 */
export function loadPolicyBundle(jsonOrObj: string | unknown): PolicyBundle {
  let raw: unknown = jsonOrObj;
  if (typeof jsonOrObj === "string") {
    try {
      raw = JSON.parse(jsonOrObj);
    } catch (err) {
      throw new PolicyBundleError([`$: invalid JSON (${(err as Error).message})`]);
    }
  }
  const c = new Checker();
  const root = c.obj(raw, "$");
  if (root !== undefined) checkRoot(c, root);
  if (c.issues.length > 0) throw new PolicyBundleError(c.issues);
  return raw as PolicyBundle;
}

function checkRoot(c: Checker, root: Obj): void {
  if (root["schemaVersion"] !== POLICY_BUNDLE_VERSION) {
    c.fail("$.schemaVersion", `expected '${POLICY_BUNDLE_VERSION}'`);
  }
  const lock = c.obj(root["schemaLock"], "$.schemaLock");
  if (lock !== undefined) c.strs(lock, ["schemaPackVersion", "digestSha256", "fetchedAtUtc"], "$.schemaLock");

  const aws = c.obj(root["aws"], "$.aws");
  if (aws !== undefined) checkAws(c, aws);
  const azure = c.obj(root["azure"], "$.azure");
  if (azure !== undefined) checkAzure(c, azure);
  const gcp = c.obj(root["gcp"], "$.gcp");
  if (gcp !== undefined) checkGcp(c, gcp);

  const coverage = c.obj(root["coverage"], "$.coverage");
  if (coverage !== undefined) {
    c.strs(coverage, ["schemaVersion", "generatedAtUtc"], "$.coverage");
    for (const [entry, path] of c.items(coverage, "entries", "$.coverage", false)) {
      c.strs(entry, ["policyId", "scope"], path);
      c.oneOf(entry, "cloud", CLOUDS, path);
      c.oneOf(entry, "status", COVERAGE_STATUSES, path);
      c.oneOf(entry, "fidelity", FIDELITIES, path);
      c.strArray(entry, "artifactLogicalIds", path);
    }
  }
}

function checkAws(c: Checker, aws: Obj): void {
  const policyTypes = new Map<string, string>();
  const docs: Array<[string, (typeof AWS_POLICY_TYPES)[number]]> = [
    ["scps", "SERVICE_CONTROL_POLICY"],
    ["rcps", "RESOURCE_CONTROL_POLICY"],
  ];
  for (const [key, expectedType] of docs) {
    for (const [doc, path] of c.items(aws, key, "$.aws")) {
      const id = c.logicalId(doc, path);
      c.strs(doc, ["name", "description", "documentJson"], path);
      const type = c.oneOf(doc, "policyType", AWS_POLICY_TYPES, path);
      if (type !== undefined && type !== expectedType) {
        c.fail(`${path}.policyType`, `expected '${expectedType}' inside aws.${key}`);
      }
      if (!Number.isInteger(doc["byteLen"])) c.fail(`${path}.byteLen`, "expected integer");
      c.strArray(doc, "sourcePolicyIds", path);
      c.strArray(doc, "statementIds", path);
      if (typeof doc["documentJson"] === "string") {
        try {
          JSON.parse(doc["documentJson"]);
        } catch {
          c.fail(`${path}.documentJson`, "expected a JSON policy document string");
        }
      }
      if (id !== undefined && type !== undefined) policyTypes.set(id, type);
    }
  }
  for (const [edge, path] of c.items(aws, "attachments", "$.aws")) {
    c.logicalId(edge, path);
    c.str(edge, "targetId", path);
    const ref = c.str(edge, "policyLogicalId", path);
    const type = c.oneOf(edge, "policyType", AWS_POLICY_TYPES, path);
    if (ref === undefined) continue;
    const targetType = policyTypes.get(ref);
    if (targetType === undefined) c.fail(`${path}.policyLogicalId`, `unknown policy '${ref}'`);
    else if (type !== undefined && targetType !== type) {
      c.fail(`${path}.policyType`, `'${type}' does not match policy '${ref}' (${targetType})`);
    }
  }
}

function checkAzure(c: Checker, azure: Obj): void {
  const customIds = new Set<string>();
  const initiativeIds = new Set<string>();

  const checkRef = (owner: Obj, path: string, allowInitiative: boolean): void => {
    const ref = c.obj(owner["policyRef"], `${path}.policyRef`);
    if (ref === undefined) return;
    const refPath = `${path}.policyRef`;
    const kind = c.oneOf(ref, "kind", ["builtin", "custom", "initiative"] as const, refPath);
    if (kind === "builtin") {
      c.strs(ref, ["definitionId", "guid"], refPath);
      return;
    }
    if (kind === undefined) return;
    const id = c.str(ref, "logicalId", refPath);
    if (id === undefined) return;
    if (kind === "initiative" && !allowInitiative) {
      c.fail(`${refPath}.kind`, "initiatives cannot be nested inside an initiative");
    } else if (!(kind === "custom" ? customIds : initiativeIds).has(id)) {
      c.fail(`${refPath}.logicalId`, `unknown ${kind} '${id}'`);
    }
  };

  for (const [def, path] of c.items(azure, "customDefinitions", "$.azure")) {
    const id = c.logicalId(def, path);
    c.strs(def, ["name", "displayName", "description", "managementGroupId", "mode", "sourcePolicyId"], path);
    if (def["policyRule"] === undefined || def["policyRule"] === null) {
      c.fail(`${path}.policyRule`, "required");
    }
    c.optRecordOfObjects(def, "parameters", path);
    if (id !== undefined) customIds.add(id);
  }
  for (const [init, path] of c.items(azure, "initiatives", "$.azure")) {
    const id = c.logicalId(init, path);
    c.strs(init, ["name", "displayName", "description", "managementGroupId"], path);
    c.strArray(init, "sourcePolicyIds", path);
    for (const [member, memberPath] of c.items(init, "members", path, false)) {
      c.str(member, "referenceId", memberPath);
      checkRef(member, memberPath, false);
      c.optRecordOfObjects(member, "parameterValues", memberPath);
    }
    if (id !== undefined) initiativeIds.add(id);
  }
  const assignmentIds = new Set<string>();
  for (const [assign, path] of c.items(azure, "assignments", "$.azure")) {
    const id = c.logicalId(assign, path);
    c.strs(assign, ["name", "displayName", "scopeId"], path);
    c.oneOf(assign, "enforcementMode", ENFORCEMENT_MODES, path);
    checkRef(assign, path, true);
    c.optRecordOfObjects(assign, "parameterValues", path);
    c.strArray(assign, "sourcePolicyIds", path);
    if (id !== undefined) assignmentIds.add(id);
  }
  for (const [ex, path] of c.items(azure, "exemptions", "$.azure")) {
    c.logicalId(ex, path);
    c.strs(ex, ["name", "scopeId", "category", "description", "waiverId"], path);
    c.strArray(ex, "policyDefinitionReferenceIds", path, true);
    const expires = c.str(ex, "expiresOn", path);
    if (expires !== undefined && Number.isNaN(Date.parse(expires))) {
      c.fail(`${path}.expiresOn`, "expected an ISO 8601 timestamp");
    }
    const ref = c.str(ex, "assignmentLogicalId", path);
    if (ref !== undefined && !assignmentIds.has(ref)) {
      c.fail(`${path}.assignmentLogicalId`, `unknown assignment '${ref}'`);
    }
  }
}

function checkGcp(c: Checker, gcp: Obj): void {
  for (const [cc, path] of c.items(gcp, "customConstraints", "$.gcp")) {
    c.logicalId(cc, path);
    c.strs(cc, ["name", "parentOrg", "displayName", "description", "conditionCel", "sourcePolicyId"], path);
    c.oneOf(cc, "actionType", GCP_ACTION_TYPES, path);
    c.strArray(cc, "resourceTypes", path);
    c.strArray(cc, "methodTypes", path);
  }
  for (const [policy, path] of c.items(gcp, "orgPolicies", "$.gcp")) {
    c.logicalId(policy, path);
    c.strs(policy, ["parentTarget", "constraintName"], path);
    c.optBool(policy, "inheritFromParent", path);
    c.optBool(policy, "reset", path);
    c.strArray(policy, "sourcePolicyIds", path);
    for (const [rule, rulePath] of c.items(policy, "rules", path, false)) {
      for (const key of ["allowAll", "denyAll", "enforce"]) c.optBool(rule, key, rulePath, true);
      c.strArray(rule, "allowedValues", rulePath, true);
      c.strArray(rule, "deniedValues", rulePath, true);
      const cel = rule["conditionCel"];
      if (cel !== undefined && cel !== null && typeof cel !== "string") {
        c.fail(`${rulePath}.conditionCel`, "expected string | null");
      }
    }
  }
}
