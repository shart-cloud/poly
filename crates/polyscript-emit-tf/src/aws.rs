//! `AwsBundle` -> `aws/main.tf.json` (hashicorp/aws).

use polyscript_ir::{AwsBundle, AwsPolicyType};
use serde_json::Value;

use crate::json::{Obj, object, reference, required_provider, resource_block};

pub(crate) const POLICY: &str = "aws_organizations_policy";
pub(crate) const ATTACHMENT: &str = "aws_organizations_policy_attachment";

/// Terraform `type` string for an AWS Organizations policy.
pub(crate) fn policy_type_str(policy_type: AwsPolicyType) -> &'static str {
    match policy_type {
        AwsPolicyType::ServiceControlPolicy => "SERVICE_CONTROL_POLICY",
        AwsPolicyType::ResourceControlPolicy => "RESOURCE_CONTROL_POLICY",
    }
}

/// Returns `None` when the bundle has no AWS resources.
pub(crate) fn emit(aws: &AwsBundle) -> Option<Value> {
    if aws.scps.is_empty() && aws.rcps.is_empty() && aws.attachments.is_empty() {
        return None;
    }

    let mut policies = Obj::new();
    for doc in aws.scps.iter().chain(aws.rcps.iter()) {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(doc.name.as_str()));
        body.insert("description".into(), Value::from(doc.description.as_str()));
        body.insert("type".into(), Value::from(policy_type_str(doc.policy_type)));
        body.insert("content".into(), Value::from(doc.document_json.as_str()));
        policies.insert(doc.logical_id.clone(), object(body));
    }

    let mut attachments = Obj::new();
    for edge in &aws.attachments {
        let mut body = Obj::new();
        body.insert(
            "policy_id".into(),
            reference(POLICY, &edge.policy_logical_id, "id"),
        );
        body.insert("target_id".into(), Value::from(edge.target_id.as_str()));
        attachments.insert(edge.logical_id.clone(), object(body));
    }

    let mut root = Obj::new();
    root.insert(
        "terraform".into(),
        required_provider("aws", "hashicorp/aws", "~> 5.0"),
    );
    root.insert(
        "resource".into(),
        resource_block(vec![(POLICY, policies), (ATTACHMENT, attachments)]),
    );
    Some(object(root))
}
