//! Terraform / OpenTofu emitter (`PolicyBundle` -> deterministic `*.tf.json`).
//!
//! Architectural invariant (ADR 0002): MUST depend only on `polyscript-ir`
//! (never `polyscript-core`). Contains zero policy lowering or packing logic:
//! every `PolicyBundle` object maps 1:1 onto one Terraform resource whose
//! address name is the object's `StableLogicalId`.
//!
//! Owned by ticket `11-terraform-emitter`.

mod aws;
mod azure;
mod gcp;
mod json;

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use polyscript_ir::{AzurePolicyRef, PolicyBundle};

pub use azure::management_group_arm_id;
pub use gcp::short_constraint_name;
pub use polyscript_ir::POLICY_BUNDLE_VERSION;

/// File name written inside each per-cloud provider root.
pub const MAIN_TF_JSON: &str = "main.tf.json";

/// Rendered per-cloud Terraform JSON documents. `None` means the bundle has no
/// resources for that cloud.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerraformOutput {
    pub aws_tf_json: Option<String>,
    pub azure_tf_json: Option<String>,
    pub gcp_tf_json: Option<String>,
}

impl TerraformOutput {
    /// `(provider root directory name, rendered document)` in fixed order.
    pub fn roots(&self) -> [(&'static str, Option<&str>); 3] {
        [
            ("aws", self.aws_tf_json.as_deref()),
            ("azure", self.azure_tf_json.as_deref()),
            ("gcp", self.gcp_tf_json.as_deref()),
        ]
    }
}

/// Pure, deterministic `PolicyBundle` -> `*.tf.json` mapping.
///
/// Callers handling untrusted bundles should run [`validate_bundle`] first;
/// [`write_terraform_dir`] does so automatically.
pub fn emit_terraform(bundle: &PolicyBundle) -> TerraformOutput {
    TerraformOutput {
        aws_tf_json: aws::emit(&bundle.aws).map(|root| json::render(&root)),
        azure_tf_json: azure::emit(&bundle.azure).map(|root| json::render(&root)),
        gcp_tf_json: gcp::emit(&bundle.gcp).map(|root| json::render(&root)),
    }
}

/// Bundle contract violations that would produce lossy or broken Terraform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmitError {
    UnsupportedSchemaVersion {
        found: String,
    },
    InvalidLogicalId {
        resource_type: &'static str,
        logical_id: String,
    },
    DuplicateLogicalId {
        resource_type: &'static str,
        logical_id: String,
    },
    DanglingReference {
        from: String,
        resource_type: &'static str,
        logical_id: String,
    },
    AttachmentTypeMismatch {
        attachment: String,
        policy: String,
    },
    NestedInitiative {
        initiative: String,
        member: String,
    },
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found } => write!(
                f,
                "unsupported PolicyBundle schemaVersion `{found}` (expected `{POLICY_BUNDLE_VERSION}`)"
            ),
            Self::InvalidLogicalId {
                resource_type,
                logical_id,
            } => write!(
                f,
                "logical id `{logical_id}` is not a valid Terraform name for `{resource_type}`"
            ),
            Self::DuplicateLogicalId {
                resource_type,
                logical_id,
            } => {
                write!(
                    f,
                    "duplicate logical id `{logical_id}` for `{resource_type}`"
                )
            }
            Self::DanglingReference {
                from,
                resource_type,
                logical_id,
            } => write!(
                f,
                "`{from}` references missing `{resource_type}.{logical_id}`"
            ),
            Self::AttachmentTypeMismatch { attachment, policy } => write!(
                f,
                "attachment `{attachment}` policyType differs from policy `{policy}`"
            ),
            Self::NestedInitiative { initiative, member } => write!(
                f,
                "initiative `{initiative}` member `{member}` references another initiative"
            ),
        }
    }
}

impl std::error::Error for EmitError {}

/// Terraform block label rule: `[A-Za-z_][A-Za-z0-9_-]*`.
pub fn is_valid_terraform_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Records every logical id of one resource type, flagging bad or repeated ids.
fn register<'a>(
    resource_type: &'static str,
    ids: impl Iterator<Item = &'a str>,
    errors: &mut Vec<EmitError>,
) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !is_valid_terraform_name(id) {
            errors.push(EmitError::InvalidLogicalId {
                resource_type,
                logical_id: id.to_string(),
            });
        }
        if !seen.insert(id) {
            errors.push(EmitError::DuplicateLogicalId {
                resource_type,
                logical_id: id.to_string(),
            });
        }
    }
    seen
}

fn require(
    known: &BTreeSet<&str>,
    from: &str,
    resource_type: &'static str,
    logical_id: &str,
    errors: &mut Vec<EmitError>,
) {
    if !known.contains(logical_id) {
        errors.push(EmitError::DanglingReference {
            from: from.to_string(),
            resource_type,
            logical_id: logical_id.to_string(),
        });
    }
}

/// Checks the structural preconditions of a 1:1 lossless Terraform mapping.
/// Performs no policy validation (that is `polyscript-core`'s job).
pub fn validate_bundle(bundle: &PolicyBundle) -> Result<(), Vec<EmitError>> {
    let mut errors = Vec::new();
    if bundle.schema_version != POLICY_BUNDLE_VERSION {
        errors.push(EmitError::UnsupportedSchemaVersion {
            found: bundle.schema_version.clone(),
        });
    }
    validate_aws(bundle, &mut errors);
    validate_azure(bundle, &mut errors);
    let gcp = &bundle.gcp;
    register(
        gcp::CUSTOM_CONSTRAINT,
        gcp.custom_constraints.iter().map(|c| c.logical_id.as_str()),
        &mut errors,
    );
    register(
        gcp::POLICY,
        gcp.org_policies.iter().map(|p| p.logical_id.as_str()),
        &mut errors,
    );
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_aws(bundle: &PolicyBundle, errors: &mut Vec<EmitError>) {
    let aws = &bundle.aws;
    let docs = || aws.scps.iter().chain(aws.rcps.iter());
    let policies = register(aws::POLICY, docs().map(|d| d.logical_id.as_str()), errors);
    register(
        aws::ATTACHMENT,
        aws.attachments.iter().map(|a| a.logical_id.as_str()),
        errors,
    );
    for edge in &aws.attachments {
        require(
            &policies,
            &edge.logical_id,
            aws::POLICY,
            &edge.policy_logical_id,
            errors,
        );
        let mismatch = docs()
            .any(|d| d.logical_id == edge.policy_logical_id && d.policy_type != edge.policy_type);
        if mismatch {
            errors.push(EmitError::AttachmentTypeMismatch {
                attachment: edge.logical_id.clone(),
                policy: edge.policy_logical_id.clone(),
            });
        }
    }
}

fn validate_azure(bundle: &PolicyBundle, errors: &mut Vec<EmitError>) {
    let az = &bundle.azure;
    let defs = register(
        azure::DEFINITION,
        az.custom_definitions.iter().map(|d| d.logical_id.as_str()),
        errors,
    );
    let inits = register(
        azure::SET_DEFINITION,
        az.initiatives.iter().map(|i| i.logical_id.as_str()),
        errors,
    );
    let assigns = register(
        azure::ASSIGNMENT,
        az.assignments.iter().map(|a| a.logical_id.as_str()),
        errors,
    );
    register(
        azure::EXEMPTION,
        az.exemptions.iter().map(|e| e.logical_id.as_str()),
        errors,
    );
    let check_ref =
        |from: &str, policy_ref: &AzurePolicyRef, errors: &mut Vec<EmitError>| match policy_ref {
            AzurePolicyRef::Builtin { .. } => {}
            AzurePolicyRef::Custom { logical_id } => {
                require(&defs, from, azure::DEFINITION, logical_id, errors);
            }
            AzurePolicyRef::Initiative { logical_id } => {
                require(&inits, from, azure::SET_DEFINITION, logical_id, errors);
            }
        };
    for init in &az.initiatives {
        for member in &init.members {
            if matches!(member.policy_ref, AzurePolicyRef::Initiative { .. }) {
                errors.push(EmitError::NestedInitiative {
                    initiative: init.logical_id.clone(),
                    member: member.reference_id.clone(),
                });
            }
            check_ref(&init.logical_id, &member.policy_ref, errors);
        }
    }
    for assign in &az.assignments {
        check_ref(&assign.logical_id, &assign.policy_ref, errors);
    }
    for exempt in &az.exemptions {
        require(
            &assigns,
            &exempt.logical_id,
            azure::ASSIGNMENT,
            &exempt.assignment_logical_id,
            errors,
        );
    }
}

/// Validates the bundle, then writes `<out_dir>/{aws,azure,gcp}/main.tf.json`.
///
/// A cloud with no resources gets no file; any stale `main.tf.json` left from a
/// previous emit in that provider root is removed so it cannot be re-applied.
/// Returns the paths written, in `aws`, `azure`, `gcp` order.
pub fn write_terraform_dir(bundle: &PolicyBundle, out_dir: &Path) -> io::Result<Vec<PathBuf>> {
    if let Err(errors) = validate_bundle(bundle) {
        let message = errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(io::Error::new(io::ErrorKind::InvalidData, message));
    }
    let output = emit_terraform(bundle);
    let mut written = Vec::new();
    for (cloud, document) in output.roots() {
        let path = out_dir.join(cloud).join(MAIN_TF_JSON);
        match document {
            Some(text) => {
                fs::create_dir_all(out_dir.join(cloud))?;
                fs::write(&path, text)?;
                written.push(path);
            }
            None => match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            },
        }
    }
    Ok(written)
}
