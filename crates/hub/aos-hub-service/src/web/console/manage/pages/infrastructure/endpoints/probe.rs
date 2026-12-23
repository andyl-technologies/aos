//! Endpoint probe signing identity fields and validation.

use aos_hub_db::db::EndpointProbeSigningIdentity;
use maud::{Html, html};

use crate::web::console::manage::form::{Choice, Field, Rule, Step};
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

const GENERATE: &str = "openssl genpkey -algorithm ed25519 -out endpoint-key.pem
openssl pkey -in endpoint-key.pem -pubout -outform DER | tail -c 32 | openssl base64 | tr '+/' '-_' | tr -d '='";

const SEED: &str = "openssl pkey -in endpoint-key.pem -outform DER | tail -c 32 | openssl base64 | tr '+/' '-_' | tr -d '='";

/// Parses a stored probe signing identity JSON string.
pub(super) fn parse(configuration: &str) -> Option<EndpointProbeSigningIdentity> {
    serde_json::from_str(configuration).ok()
}

/// Builds the probe signing step.
pub(super) fn step(current: Option<&EndpointProbeSigningIdentity>) -> Step {
    let provider = current.map_or("external", |identity| identity.provider.as_str());
    let reference = current.map_or("", |identity| identity.signer_secret_ref.as_str());
    let public_key = current.map_or("", |identity| identity.public_key.as_str());
    Step::new("Probe signing")
        .aside(html! {
            @if current.is_none() { (instructions()) }
            @else { details { summary { "Generate keypair" } (instructions()) } }
        })
        .field(
            Field::text("public_key", "Public key")
                .hint("43-char base64url Ed25519 public key.")
                .placeholder("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                .value(public_key)
                .required(),
        )
        .field(
            Field::select(
                "signer",
                "Key store",
                vec![
                    Choice::new("external", "External CDN / proxy"),
                    Choice::new("native_file", "Hub host file"),
                    Choice::new("worker_secret", "Cloudflare Worker secret"),
                ],
            )
            .value(provider)
            .required(),
        )
        .field(
            Field::text("signer_ref", "Key reference")
                .hint("Reference name only—never paste private keys.")
                .placeholder("packages-endpoint-key-1")
                .value(reference)
                .required()
                .rule(Rule::MaxLength(512)),
        )
}

fn instructions() -> Html {
    html! {
        p { "Requires OpenSSL 1.1.1+ (not macOS LibreSSL). Generate keypair and print public key:" }
        (ui::copyable(GENERATE))
        p { "Print raw private seed:" }
        (ui::copyable(SEED))
    }
}

/// Serializes validated probe signing inputs to canonical JSON.
///
/// # Errors
///
/// Returns field errors for invalid public keys or pasted private keys.
pub(super) fn configuration(values: &Values) -> Result<String, ActionError> {
    let public_key = values.get("public_key").trim_end_matches('=');
    aos_crypto::ed25519::parse_verifying_key_base64url(public_key).map_err(|_| {
        ActionError::field(
            "public_key",
            "Invalid Ed25519 public key. Expected 43 base64url characters.",
        )
    })?;
    let reference = values.get("signer_ref");
    if reference.contains("PRIVATE KEY") {
        return Err(ActionError::field(
            "signer_ref",
            "Enter a reference name only—never paste private keys.",
        ));
    }
    serde_json::to_string(&EndpointProbeSigningIdentity {
        provider: values.get("signer").to_string(),
        signer_secret_ref: reference.to_string(),
        public_key: public_key.to_string(),
    })
    .map_err(|_| ActionError::field("public_key", "Failed to serialize probe signing config."))
}

/// Returns a concise label for a probe signing key store.
pub(super) fn signer_label(provider: &str) -> &'static str {
    match provider {
        "native_file" => "Hub host file",
        "worker_secret" => "Cloudflare Worker secret",
        _ => "External signer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    #[test]
    fn the_stored_text_is_exactly_what_the_service_validates() {
        let body = format!("public_key={KEY}=&signer=external&signer_ref=key-1");
        let stored = configuration(&Values::from_body(body.as_bytes())).unwrap();
        assert_eq!(
            stored,
            format!(r#"{{"provider":"external","signerSecretRef":"key-1","publicKey":"{KEY}"}}"#)
        );
        assert_eq!(parse(&stored).unwrap().signer_secret_ref, "key-1");
        assert!(parse("probe:old").is_none());
    }

    #[test]
    fn keys_in_the_wrong_form_or_place_are_refused() {
        let field = |body: &str| match configuration(&Values::from_body(body.as_bytes())) {
            Err(ActionError::Field(field, _)) => field,
            other => panic!("expected a field problem, got {other:?}"),
        };
        assert_eq!(
            field("public_key=abc&signer=external&signer_ref=x"),
            "public_key"
        );
        assert_eq!(
            field(&format!(
                "public_key={KEY}&signer=external&signer_ref=-----BEGIN PRIVATE KEY-----"
            )),
            "signer_ref"
        );
    }
}
