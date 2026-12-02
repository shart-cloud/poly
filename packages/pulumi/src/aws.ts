/**
 * AWS Organizations driver: maps `PolicyBundle.aws` 1:1 onto `organizations.Policy` and
 * `organizations.PolicyAttachment`. SCP/RCP documents arrive already minified and packed.
 */
import * as organizations from "@pulumi/aws/organizations";
import * as pulumi from "@pulumi/pulumi";

import type { AwsBundle, AwsPolicyDoc } from "./generated/policy-bundle.ts";
import { idsOf, resolveRef } from "./internal.ts";

export class AwsGuardrails extends pulumi.ComponentResource {
  /** Packed SCPs and RCPs keyed by `StableLogicalId`. */
  public readonly policies: Readonly<Record<string, organizations.Policy>>;
  /** Attachment edges keyed by `StableLogicalId`. */
  public readonly attachments: Readonly<Record<string, organizations.PolicyAttachment>>;

  constructor(name: string, bundle: AwsBundle, opts?: pulumi.ComponentResourceOptions) {
    super("polyscript:aws:AwsGuardrails", name, {}, opts);
    const parent = { parent: this };

    const policies: Record<string, organizations.Policy> = {};
    const docs: ReadonlyArray<AwsPolicyDoc> = [...(bundle.scps ?? []), ...(bundle.rcps ?? [])];
    for (const doc of docs) {
      policies[doc.logicalId] = new organizations.Policy(
        doc.logicalId,
        {
          name: doc.name,
          description: doc.description,
          type: doc.policyType,
          content: doc.documentJson,
        },
        parent,
      );
    }

    const attachments: Record<string, organizations.PolicyAttachment> = {};
    for (const edge of bundle.attachments ?? []) {
      const policy = resolveRef(policies, edge.policyLogicalId, `AWS attachment '${edge.logicalId}'`);
      attachments[edge.logicalId] = new organizations.PolicyAttachment(
        edge.logicalId,
        { policyId: policy.id, targetId: edge.targetId },
        parent,
      );
    }

    this.policies = policies;
    this.attachments = attachments;
    this.registerOutputs({
      policyIds: idsOf(policies),
      attachmentIds: idsOf(attachments),
    });
  }
}
