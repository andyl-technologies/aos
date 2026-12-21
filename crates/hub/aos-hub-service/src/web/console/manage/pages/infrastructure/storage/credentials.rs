//! Connects, replaces, and checks the credentials of private storage.
//!
//! The Hub never receives a secret. It stores where an exact version lives in
//! the operator's secret manager and a fingerprint of its value, so that a
//! substituted secret is noticed.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::common::{operation_state, plain_warnings, recent_checks};
use super::super::estate::{Estate, Kind, binding_name, detail_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// What a credential is for: wire name, label, and why it's needed.
const PURPOSES: &[(&str, &str, &str)] = &[
    ("read", "Read files", "Needed to serve downloads."),
    (
        "write",
        "Write files",
        "Needed to publish releases and push to caches.",
    ),
    (
        "delete",
        "Delete files",
        "Needed to free space when a cache is cleaned up.",
    ),
    (
        "list",
        "List files",
        "Needed to compare what's stored with what the Hub expects.",
    ),
    (
        "presign",
        "Sign download links",
        "Lets clients download straight from the bucket with short-lived links.",
    ),
];

fn purpose_label(purpose: &str) -> &'static str {
    PURPOSES
        .iter()
        .find(|(key, ..)| *key == purpose)
        .map_or("Unknown use", |(_, label, _)| label)
}

/// Renders each credential with its last check.
///
/// # Errors
///
/// Returns a failure to read the credential metadata.
pub(super) async fn section(
    cx: &Cx,
    binding: &pb::Binding,
    current: &[pb::BindingCredential],
) -> Result<Html, PageError> {
    let id = &binding.stable_id;
    let checks = recent_checks(
        cx,
        pb::operation_resource_ref::Target::BindingId(id.clone()),
    )
    .await?;
    let rows: Vec<Vec<Html>> = PURPOSES
        .iter()
        .map(|(purpose, label, about)| {
            let credential = current
                .iter()
                .find(|credential| credential.purpose == *purpose);
            let change = cx.action_href_with("binding-credential", &[("id", id), ("purpose", purpose)]);
            let check =
                cx.action_href_with("binding-credential-check", &[("id", id), ("purpose", purpose)]);
            vec![
                html! { (label) small { (about) } },
                match credential {
                    None => ui::badge(Tone::Quiet, "Not connected"),
                    Some(credential) => state(credential, last_check(&checks, credential)),
                },
                html! {
                    @if let Some(credential) = credential {
                        code { (credential.secret_version_ref) }
                        small { "Version " (credential.generation) ", connected " (ui::time(credential.created_at)) }
                    } @else { span.dim { "None" } }
                },
                html! {
                    @if credential.is_some() {
                        a href=(change) { "Replace" span.sr-only { " the credential to " (label) } } " "
                        a href=(check) { "Check now" span.sr-only { " whether the Hub can " (label) } }
                    } @else {
                        a href=(change) { "Connect" span.sr-only { " a credential to " (label) } }
                    }
                },
            ]
        })
        .collect();
    // Checks finish in the background within seconds.
    let checking = current.iter().any(|credential| {
        credential.validation_state == "validating"
            || matches!(last_check(&checks, credential), Some("pending" | "running"))
    });
    Ok(ui::live(
        "storage-credentials",
        checking,
        ui::section(
            "Credentials",
            "Each ability has its own credential, so you can grant only what's needed and replace one without touching the others.",
            ui::table(
                "Credentials",
                &["The Hub can", "Status", "Kept at", "Actions"],
                &rows,
                html! {},
            ),
        ),
    ))
}

/// Finds the state of the latest check of exactly this credential version.
fn last_check<'a>(
    checks: &'a [pb::OperationDetail],
    credential: &pb::BindingCredential,
) -> Option<&'a str> {
    checks
        .iter()
        .find(|check| {
            serde_json::from_str::<serde_json::Value>(&check.detail_json).is_ok_and(|detail| {
                detail["purpose"] == credential.purpose.as_str()
                    && detail["credentialGeneration"] == credential.generation
            })
        })
        .map(operation_state)
}

fn state(credential: &pb::BindingCredential, last_check: Option<&str>) -> Html {
    let unanswered = !matches!(credential.validation_state.as_str(), "valid" | "invalid");
    if unanswered && last_check == Some("failed") {
        return html! {
            (ui::badge(Tone::Bad, "Check failed"))
            small { "The Hub couldn't finish the check. Make sure the service address is right and reachable, then check again." }
        };
    }

    let (tone, label) = match (credential.validation_state.as_str(), last_check) {
        (_, Some("pending" | "running")) | ("validating", _) => (Tone::Busy, "Being checked"),
        ("valid", _) => (Tone::Good, "Working"),
        ("invalid", _) => (Tone::Bad, "Doesn't work"),
        _ => (Tone::Warn, "Not checked"),
    };
    html! {
        (ui::badge(tone, label))
        small {
            @if credential.validation_error.is_empty() {
                @if credential.validated_at > 0 { "Checked " (ui::time(credential.validated_at)) }
            } @else { (credential.validation_error) }
        }
    }
}

async fn private_binding(cx: &Cx, id: &str) -> Result<pb::Binding, PageError> {
    let estate = Estate::load(cx, &[Kind::Storage]).await?;
    estate
        .binding(id)
        .filter(|binding| estate.owns(&binding.owner_scope_key))
        .filter(|binding| super::needs_credentials(binding))
        .cloned()
        .ok_or(PageError::NotFound)
}

async fn current(
    cx: &Cx,
    id: &str,
    purpose: &str,
) -> Result<Option<pb::BindingCredential>, RpcError> {
    Ok(cx
        .svc
        .current_binding_credentials(cx.auth(), id)
        .await?
        .into_iter()
        .find(|credential| credential.purpose == purpose))
}

/// Connects a credential, or replaces the current one.
pub(in super::super) struct ConnectCredential;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConnectCredential {
    fn meta(&self) -> Meta {
        Meta {
            key: "binding-credential",
            permission: "binding.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let binding = private_binding(cx, id).await?;
        let name = binding_name(&binding);
        let choices = PURPOSES
            .iter()
            .map(|(key, label, about)| Choice::new(*key, *label).about(*about))
            .collect();
        Ok(
            Form::new(
                format!("Connect a credential for {name}"),
                detail_href(cx, Kind::Storage, id),
            )
            .intro("The Hub never sees the secret on this page. You keep it in your secret manager and tell the Hub which one to use.")
            .step(
                Step::new("Purpose").field(Field::hidden("id", id)).field(
                    Field::cards("purpose", "What is it for?", choices)
                        .value("read")
                        .required(),
                ),
            )
            .step(
                Step::new("Create the key")
                    .aside(key_instructions(&binding))
                    .field(
                        Field::text("reference", "Where is the secret kept?")
                            .hint("The provider, the folder, the name, and the exact version.")
                            .placeholder("vault://storage/release-artifacts/v3")
                            .help("Use vault, native, worker, or secret as the provider, whichever your Hub's operator set up. The version makes sure that the Hub never switches to a new secret on its own.")
                            .required()
                            .rule(Rule::MaxLength(128)),
                    ),
            )
            .step(
                Step::new("Fingerprint")
                    .about("The fingerprint lets the Hub notice if someone swaps the secret. It doesn't reveal the secret.")
                    .aside(html! {
                        p { "Run this where you have the secret, then paste the 64 characters it prints:" }
                        (ui::copyable("printf '%s' \"$KEY_ID:$SECRET_KEY:$REGION\" | openssl dgst -sha256 -r | cut -d' ' -f1"))
                    })
                    .field(
                        Field::text("fingerprint", "SHA-256 fingerprint")
                            .placeholder("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                            .required(),
                    ),
            ),
        )
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if let Some(problem) = reference_problem(values.get("reference")) {
            errors.insert("reference".to_string(), problem);
        }
        let fingerprint = values.get("fingerprint");
        let well_formed =
            fingerprint.len() == 64 && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !fingerprint.is_empty() && !well_formed {
            errors.insert(
                "fingerprint".to_string(),
                "A SHA-256 fingerprint has exactly 64 characters: numbers and the letters a to f."
                    .to_string(),
            );
        } else if fingerprint.eq_ignore_ascii_case(EMPTY_FINGERPRINT) {
            errors.insert(
                "fingerprint".to_string(),
                "This is the fingerprint of nothing at all. Check that the command had the secret to work with.".to_string(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let binding = private_binding(cx, id).await?;
        let name = binding_name(&binding);
        let purpose = values.get("purpose");
        let label = purpose_label(purpose);
        let existing = current(cx, id, purpose).await?;
        let request = pb::PlanBindingCredentialRequest {
            binding_id: id.to_string(),
            purpose: purpose.to_string(),
            secret_version_ref: values.get("reference").to_string(),
            expected_resource_version: binding.resource_version.clone(),
            idempotency_key: key.to_string(),
            expected_current_generation: existing
                .as_ref()
                .map_or(0, |credential| credential.generation),
            credential_fingerprint: values.get("fingerprint").to_lowercase(),
        };

        let Some(existing) = existing else {
            let response = cx
                .svc
                .plan_set_binding_credential(cx.auth(), request)
                .await
                .map_err(secret_problem)?;
            return Ok(
                Review::planned(response, format!("connect a credential to {name}."))?
                    .change(Change::add("The Hub can", label))
                    .change(Change::add("Secret", values.get("reference")))
                    .consequence(
                        "The Hub checks the credential against the bucket before relying on it.",
                    )
                    .confirm("Connect"),
            );
        };
        let response = cx
            .svc
            .plan_rotate_binding_credential(cx.auth(), request)
            .await
            .map_err(secret_problem)?;
        Ok(Review::planned(
            response,
            format!(
                "replace the credential {name} uses to {}.",
                label.to_lowercase()
            ),
        )?
        .changes([
            Change::update(
                "Secret",
                &existing.secret_version_ref,
                values.get("reference"),
            ),
            Change::update(
                "Credential version",
                existing.generation.to_string(),
                (existing.generation + 1).to_string(),
            ),
        ])
        .consequence(
            "The new credential is checked first. Registries and caches move to it one at a time.",
        )
        .consequence(
            "Keep the old secret valid until the write history shows that nothing uses it.",
        )
        .confirm("Replace credential"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let id = values.get("id");
        let purpose = values.get("purpose");
        let request = confirm!(confirmed, ApplyBindingCredentialRequest);
        // The plan already fixed whether this is a first or a replacement
        // credential. A retry after success sees the new one, so trying the
        // kind it was planned as is the only reliable order.
        let replacing = current(cx, id, purpose).await?.is_some();
        let applied = if replacing {
            cx.svc
                .apply_rotate_binding_credential(cx.auth(), request.clone())
                .await
        } else {
            cx.svc
                .apply_set_binding_credential(cx.auth(), request.clone())
                .await
        };
        if let Err(error) = applied {
            if !replacing {
                return Err(error);
            }
            cx.svc
                .apply_set_binding_credential(cx.auth(), request)
                .await
                .map_err(|_| error)?;
        }

        let check = cx.action_href_with(
            "binding-credential-check",
            &[("id", id), ("purpose", purpose)],
        );
        let next = detail_href(cx, Kind::Storage, id);
        Ok(Receipt::done("Credential connected", next).page(html! {
            p { "Check it now, so that you find out about a typo or a missing permission before anyone needs the storage." }
            p { (ui::button("Check the credential", &check)) }
            @if purpose == "read" {
                p { "To publish here too, "
                    a href=(cx.action_href_with("binding-credential", &[("id", id), ("purpose", "write"), ("reference", values.get("reference"))])) { "connect a credential for writing" }
                    ". It can be the same secret if its key may write."
                }
            }
        }))
    }
}

/// SHA-256 of an empty input, the usual result of unset shell variables.
const EMPTY_FINGERPRINT: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn reference_problem(reference: &str) -> Option<String> {
    if reference.is_empty() {
        return None;
    }
    if !reference.contains("://") {
        // Pasting the secret itself is the mistake to catch loudly.
        return Some(
            "This doesn't look like a location. Enter where the secret is kept, like vault://storage/release-artifacts/v3, never the secret itself.".to_string(),
        );
    }
    aos_hub_model::secret_version::validate_secret_version_ref(reference)
        .err()
        .map(|_| {
            "Use provider://folder/name/version with vault, native, worker, or secret as the provider, and a version like v3.".to_string()
        })
}

/// Points a failure to open the secret at the answer that causes it.
fn secret_problem(error: RpcError) -> ActionError {
    let RpcError::FailedPrecondition(message) = &error else {
        return error.into();
    };
    if message.contains("provider is not configured") {
        ActionError::field(
            "reference",
            "This Hub isn't connected to a secret manager yet. Ask the people who run the Hub to connect one.",
        )
    } else if message.contains("cannot be resolved") {
        ActionError::field(
            "reference",
            "The Hub can't find a secret there. Check the name and version, and that the people who run the Hub have made this secret available to it.",
        )
    } else if message.contains("fingerprint") {
        ActionError::field(
            "fingerprint",
            "The secret kept there has a different fingerprint. Check that this is the right version, and that you saved the key ID, secret, and region exactly as you typed them in the command.",
        )
    } else {
        error.into()
    }
}

fn key_instructions(binding: &pb::Binding) -> Html {
    use pb::binding_spec::Provider;

    let provider = binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref());
    let region = match provider {
        Some(Provider::S3(provider)) => provider.signing_region.as_str(),
        Some(Provider::R2(provider)) => provider.signing_region.as_str(),
        _ => "",
    };
    html! {
        ol {
            @if matches!(provider, Some(Provider::R2(_))) {
                li { "In the Cloudflare dashboard, open R2 and choose Manage API tokens." }
                li { "Create a token limited to this bucket. Choose Object Read only for reading, or Object Read & Write for anything else." }
                li { "Copy the Access Key ID and the Secret Access Key. Cloudflare shows them only once." }
            } @else if super::provider_label(binding) == "Amazon S3" {
                li { "In the AWS console, open IAM and create a user for the Hub, without console access." }
                li { "Give it a policy limited to this bucket: s3:GetObject to read, s3:PutObject to write, s3:DeleteObject to delete, and s3:ListBucket to list." }
                li { "Under Security credentials, create an access key and copy both parts. AWS shows the secret only once." }
            } @else {
                li { "In your provider's console, create an access key limited to this bucket and to what you chose in the previous step." }
                li { "Copy the key ID and the secret. Most providers show the secret only once." }
            }
            li {
                "Save them in your secret manager as one value: the key ID, the secret, and the region, separated by colons."
                (ui::copyable(&format!("KEY_ID:SECRET_KEY:{region}")))
            }
        }
    }
}

/// Tests a credential against the bucket.
pub(in super::super) struct CheckCredential;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CheckCredential {
    fn meta(&self) -> Meta {
        Meta {
            key: "binding-credential-check",
            permission: "binding.manage",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (id, purpose) = (values.get("id"), values.get("purpose"));
        let binding = private_binding(cx, id).await?;
        if current(cx, id, purpose).await?.is_none() {
            return Err(PageError::NotFound);
        }
        Ok(Form::new(
            format!("Check a credential for {}", binding_name(&binding)),
            detail_href(cx, Kind::Storage, id),
        )
        .intro(format!(
            "The Hub tries the credential against the bucket to see whether it can {}. This doesn't change any of your files.",
            purpose_label(purpose).to_lowercase()
        ))
        .field(Field::hidden("id", id))
        .field(Field::hidden("purpose", purpose))
        .submit("Check now"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (id, purpose) = (values.get("id"), values.get("purpose"));
        let binding = private_binding(cx, id).await?;
        let credential = current(cx, id, purpose).await?.ok_or(PageError::NotFound)?;
        let response = cx
            .svc
            .plan_validate_binding_credential(
                cx.auth(),
                pb::PlanValidateBindingCredentialRequest {
                    binding_id: id.to_string(),
                    purpose: purpose.to_string(),
                    generation: credential.generation,
                    expected_resource_version: credential.resource_version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!(
                "check whether the Hub can {} in {}.",
                purpose_label(purpose).to_lowercase(),
                binding_name(&binding)
            ),
        )?
        .confirm("Check now");
        plain_warnings(&mut review.warnings);
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .validate_binding_credential(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Check started. The result appears here in a moment",
            detail_href(cx, Kind::Storage, values.get("id")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_secret_is_never_mistaken_for_a_location() {
        let pasted = reference_problem("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI:us-east-1").unwrap();
        assert!(pasted.contains("never the secret itself"));
        assert!(!pasted.contains("AKIA"));
        assert!(reference_problem("https://vault.example.com/x").is_some());
        assert!(reference_problem("vault://storage/releases/v3").is_none());
        assert!(reference_problem("").is_none());
    }

    #[test]
    fn a_failed_check_shows_its_reason() {
        let refused = pb::BindingCredential {
            validation_state: "invalid".into(),
            validation_error: "access denied".into(),
            ..Default::default()
        };
        let html = state(&refused, Some("failed")).into_string();
        assert!(
            html.contains("Doesn't work") || html.contains("Doesn&#39;t work"),
            "{html}"
        );
        assert!(html.contains("access denied"));
    }

    #[test]
    fn only_a_check_of_the_same_version_counts() {
        let check = |generation: i64, state: &str| pb::OperationDetail {
            operation: Some(pb::OperationRef {
                state: state.into(),
                ..Default::default()
            }),
            detail_json: format!(r#"{{"purpose":"read","credentialGeneration":{generation}}}"#),
            ..Default::default()
        };
        let checks = [check(1, "failed"), check(2, "running")];
        let credential = |generation| pb::BindingCredential {
            purpose: "read".into(),
            generation,
            validation_state: "unknown".into(),
            ..Default::default()
        };

        assert_eq!(last_check(&checks, &credential(2)), Some("running"));
        assert_eq!(last_check(&checks, &credential(3)), None);
        let unanswered = state(&credential(1), last_check(&checks, &credential(1)));
        assert!(unanswered.into_string().contains("Check failed"));
    }
}
