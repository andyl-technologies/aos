//! Connects, rotates, and validates private storage credentials.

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

const PURPOSES: &[(&str, &str, &str)] = &[
    ("read", "Read", "Download objects."),
    ("write", "Write", "Publish releases and cache objects."),
    ("delete", "Delete", "Remove objects during cleanup."),
    ("list", "List", "Scan bucket inventory."),
    ("presign", "Presign", "Sign direct bucket download URLs."),
];

fn purpose_label(purpose: &str) -> &'static str {
    PURPOSES
        .iter()
        .find(|(key, ..)| *key == purpose)
        .map_or("Unknown", |(_, label, _)| label)
}

/// Renders credential status and actions on a storage binding detail page.
///
/// # Errors
///
/// Returns failures loading recent validation operations.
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
            let change =
                cx.action_href_with("binding-credential", &[("id", id), ("purpose", purpose)]);
            let check = cx.action_href_with(
                "binding-credential-check",
                &[("id", id), ("purpose", purpose)],
            );
            vec![
                html! { (label) small { (about) } },
                match credential {
                    None => ui::badge(Tone::Quiet, "Unset"),
                    Some(credential) => state(credential, last_check(&checks, credential)),
                },
                html! {
                    @if let Some(credential) = credential {
                        code { (credential.secret_version_ref) }
                        small { "v" (credential.generation) " · " (ui::time(credential.created_at)) }
                    } @else { span.dim { "None" } }
                },
                html! {
                    @if credential.is_some() {
                        a href=(change) { "Replace" } " "
                        a href=(check) { "Check" }
                    } @else {
                        a href=(change) { "Connect" }
                    }
                },
            ]
        })
        .collect();
    let checking = current.iter().any(|credential| {
        credential.validation_state == "validating"
            || matches!(last_check(&checks, credential), Some("pending" | "running"))
    });
    Ok(ui::live(
        "storage-credentials",
        checking,
        ui::section(
            "Credentials",
            ui::table(
                "Credentials",
                &["Purpose", "Status", "Secret reference", ""],
                &rows,
                html! {},
            ),
        ),
    ))
}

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
            small { "Validation did not complete. Verify endpoint reachability and retry." }
        };
    }

    let (tone, label) = match (credential.validation_state.as_str(), last_check) {
        (_, Some("pending" | "running")) | ("validating", _) => (Tone::Busy, "Checking"),
        ("valid", _) => (Tone::Good, "Valid"),
        ("invalid", _) => (Tone::Bad, "Invalid"),
        _ => (Tone::Warn, "Unchecked"),
    };
    html! {
        (ui::badge(tone, label))
        small {
            @if credential.validation_error.is_empty() {
                @if credential.validated_at > 0 { (ui::time(credential.validated_at)) }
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

/// Connects or rotates a binding credential reference.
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
        let choices = PURPOSES
            .iter()
            .map(|(key, label, about)| Choice::new(*key, *label).about(*about))
            .collect();
        Ok(
            Form::new("Connect credential", detail_href(cx, Kind::Storage, id))
                .step(
                    Step::new("Purpose").field(Field::hidden("id", id)).field(
                        Field::cards("purpose", "Purpose", choices)
                            .value("read")
                            .required(),
                    ),
                )
                .step(
                    Step::new("Secret")
                        .aside(key_instructions(&binding))
                        .field(
                            Field::text("reference", "Secret reference")
                                .hint("Format: <vault|worker|native|secret>://<namespace>/<name>/v<N>. Reference only—never paste secrets.")
                                .placeholder("vault://storage/release-artifacts/v3")
                                .required()
                                .rule(Rule::MaxLength(128)),
                        ),
                )
                .step(
                    Step::new("Fingerprint")
                        .aside(html! {
                            p { "Compute SHA-256 of KEY_ID:SECRET_KEY:REGION:" }
                            (ui::copyable("printf '%s' \"$KEY_ID:$SECRET_KEY:$REGION\" | openssl dgst -sha256 -r | cut -d' ' -f1"))
                        })
                        .field(
                            Field::text("fingerprint", "SHA-256 fingerprint")
                                .hint("64 lowercase hex characters.")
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
                "Expected 64 hexadecimal characters.".to_string(),
            );
        } else if fingerprint.eq_ignore_ascii_case(EMPTY_FINGERPRINT) {
            errors.insert(
                "fingerprint".to_string(),
                "Matches empty input. Export KEY_ID, SECRET_KEY, and REGION before hashing."
                    .to_string(),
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
            return Ok(Review::planned(
                response,
                format!("connect {label} credential to {name}."),
            )?
            .change(Change::add("Purpose", label))
            .change(Change::add("Secret reference", values.get("reference")))
            .consequence("Credential is validated against the bucket before use.")
            .confirm("Connect credential"));
        };
        let response = cx
            .svc
            .plan_rotate_binding_credential(cx.auth(), request)
            .await
            .map_err(secret_problem)?;
        Ok(
            Review::planned(response, format!("rotate {label} credential for {name}."))?
                .changes([
                    Change::update(
                        "Secret reference",
                        &existing.secret_version_ref,
                        values.get("reference"),
                    ),
                    Change::update(
                        "Generation",
                        format!("v{}", existing.generation),
                        format!("v{}", existing.generation + 1),
                    ),
                ])
                .consequence("New credential validates before replicas switch to it.")
                .consequence(
                    "Keep the previous secret valid until write revisions stop referencing it.",
                )
                .confirm("Rotate credential"),
        )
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
            p { (ui::button("Check credential", &check)) }
            @if purpose == "read" {
                p {
                    a href=(cx.action_href_with("binding-credential", &[("id", id), ("purpose", "write"), ("reference", values.get("reference"))])) { "Connect write credential" }
                }
            }
        }))
    }
}

const EMPTY_FINGERPRINT: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn reference_problem(reference: &str) -> Option<String> {
    if reference.is_empty() {
        return None;
    }
    if !reference.contains("://") {
        return Some(
            "Expected a secret store reference (e.g. vault://storage/name/v1), never the secret itself."
                .to_string(),
        );
    }
    aos_hub_model::secret_version::validate_secret_version_ref(reference)
        .err()
        .map(|_| "Expected <vault|worker|native|secret>://<namespace>/<name>/v<N>.".to_string())
}

fn secret_problem(error: RpcError) -> ActionError {
    let RpcError::FailedPrecondition(message) = &error else {
        return error.into();
    };
    if message.contains("provider is not configured") {
        ActionError::field(
            "reference",
            "Secret provider is not configured on this Hub.",
        )
    } else if message.contains("cannot be resolved") {
        ActionError::field(
            "reference",
            "Secret reference could not be resolved. Check path, version, and Hub access.",
        )
    } else if message.contains("fingerprint") {
        ActionError::field(
            "fingerprint",
            "Fingerprint mismatch. Verify secret value matches KEY_ID:SECRET_KEY:REGION.",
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
        p { "Store bucket credentials in your secret manager as:" }
        (ui::copyable(&format!("KEY_ID:SECRET_KEY:{region}")))
    }
}

/// Validates a connected credential against its bucket.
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
        Ok(
            Form::new("Check credential", detail_href(cx, Kind::Storage, id))
                .step(
                    Step::default()
                        .aside(ui::facts(&[
                            ("Storage", html! { code { (binding_name(&binding)) } }),
                            ("Purpose", html! { (purpose_label(purpose)) }),
                        ]))
                        .field(Field::hidden("id", id))
                        .field(Field::hidden("purpose", purpose)),
                )
                .submit("Check credential"),
        )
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
                "validate {} credential for {}.",
                purpose_label(purpose),
                binding_name(&binding)
            ),
        )?
        .confirm("Check credential");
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
            "Validation started.",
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
        assert!(html.contains("Invalid"), "{html}");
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
