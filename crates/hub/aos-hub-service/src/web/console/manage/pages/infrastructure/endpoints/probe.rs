//! The key an endpoint uses to prove which endpoint it is.
//!
//! When the Hub checks an address, whatever answers signs the Hub's question.
//! The Hub stores the public half of that key and where the private half is
//! kept, so that a stranger answering on the address is never mistaken for
//! the endpoint.

use aos_hub_db::db::EndpointProbeSigningIdentity;
use maud::{Html, html};

use crate::web::console::manage::form::{Choice, Field, Rule, Step};
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Prints both halves of a new key in the encoding the Hub expects.
const GENERATE: &str = "openssl genpkey -algorithm ed25519 -out endpoint-key.pem
openssl pkey -in endpoint-key.pem -pubout -outform DER | tail -c 32 | openssl base64 | tr '+/' '-_' | tr -d '='";

/// Prints the private half for the signer's configuration.
const SEED: &str = "openssl pkey -in endpoint-key.pem -outform DER | tail -c 32 | openssl base64 | tr '+/' '-_' | tr -d '='";

/// Reads a stored identity; a malformed one is treated as absent.
pub(super) fn parse(configuration: &str) -> Option<EndpointProbeSigningIdentity> {
    serde_json::from_str(configuration).ok()
}

/// Builds the step that asks for the key.
pub(super) fn step(current: Option<&EndpointProbeSigningIdentity>) -> Step {
    let provider = current.map_or("external", |identity| identity.provider.as_str());
    let reference = current.map_or("", |identity| identity.signer_secret_ref.as_str());
    let public_key = current.map_or("", |identity| identity.public_key.as_str());
    Step::new("Proof of identity")
        .about("When the Hub checks this address, the endpoint signs the answer with its own key. That's how the Hub knows it reached your endpoint and not someone else's.")
        .aside(html! {
            @if current.is_none() { (instructions()) }
            @else { details { summary { "How to make a new key" } (instructions()) } }
        })
        .field(
            Field::text("public_key", "Public key")
                .hint("The 43 characters that the second command prints. It isn't secret.")
                .placeholder("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                .value(public_key)
                .required(),
        )
        .field(
            Field::select(
                "signer",
                "Where is the private key kept?",
                vec![
                    Choice::new("external", "With the CDN, proxy, or service that answers"),
                    Choice::new("native_file", "In a file on the Hub's server"),
                    Choice::new("worker_secret", "In a Cloudflare secret, for a Hub on Cloudflare"),
                ],
            )
            .value(provider)
            .required(),
        )
        .field(
            Field::text("signer_ref", "Name of the private key")
                .hint("How the signer refers to the key, so you can find it again. Never paste the key itself.")
                .placeholder("packages-endpoint-key-1")
                .value(reference)
                .required()
                .rule(Rule::MaxLength(512)),
        )
}

fn instructions() -> Html {
    html! {
        p { "Make a key once per endpoint, on a computer with OpenSSL 1.1.1 or later. The openssl that comes with macOS can't do this, so install OpenSSL there first. The second command prints the public key:" }
        (ui::copyable(GENERATE))
        p { "Give the private half to whatever answers on the address. If that needs it in short form, print it with:" }
        (ui::copyable(SEED))
    }
}

/// Turns the answers into the exact text the service stores.
///
/// # Errors
///
/// Returns the field to correct.
pub(super) fn configuration(values: &Values) -> Result<String, ActionError> {
    let public_key = values.get("public_key").trim_end_matches('=');
    aos_crypto::ed25519::parse_verifying_key_base64url(public_key).map_err(|_| {
        ActionError::field(
            "public_key",
            "This isn't an Ed25519 public key in the expected form. Copy the 43 characters that the second command prints.",
        )
    })?;
    let reference = values.get("signer_ref");
    if reference.contains("PRIVATE KEY") {
        return Err(ActionError::field(
            "signer_ref",
            "This is the private key itself. Enter only the name it's kept under.",
        ));
    }
    serde_json::to_string(&EndpointProbeSigningIdentity {
        provider: values.get("signer").to_string(),
        signer_secret_ref: reference.to_string(),
        public_key: public_key.to_string(),
    })
    .map_err(|_| ActionError::field("public_key", "The key couldn't be saved. Try again."))
}

/// Names where the private key is kept.
pub(super) fn signer_label(provider: &str) -> &'static str {
    match provider {
        "native_file" => "A file on the Hub's server",
        "worker_secret" => "A Cloudflare secret",
        _ => "The service that answers",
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
