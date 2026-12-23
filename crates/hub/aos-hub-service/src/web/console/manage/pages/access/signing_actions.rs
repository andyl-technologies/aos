//! Guided changes to signing keys and to what they verify.

use aos_hub_api as pb;
use aos_hub_ui::ConsoleScope;
use maud::{Html, html};

use super::outdated;
use super::public_key::{self, PublicKey};
use super::signing::{self, ACTIVE, Signing, Use, latest};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

fn home(cx: &Cx) -> String {
    cx.page_href("signing")
}

fn meta(key: &'static str, risk: Risk) -> Meta {
    Meta {
        key,
        permission: "keys.manage",
        risk,
    }
}

/// Shows how to create a key pair where the private half will be used.
fn generate_help(cx: &Cx) -> Html {
    let command = match &cx.route.scope {
        ConsoleScope::Cache { .. } => {
            "nix-store --generate-binary-cache-key my-cache-1 my-cache-1.secret my-cache-1.public"
        }
        _ => "ssh-keygen -t ed25519 -f release-signing-key",
    };
    html! {
        details.technical {
            summary { "Generate key pair" }
            p.hint { "Run on the signing host. Paste the public file; keep the private file offline." }
            (ui::copyable(command))
            @if matches!(cx.route.scope, ConsoleScope::Registry { .. }) {
                p.hint { "Existing AOS keys: " code { "apr keys list" } }
            }
        }
    }
}

fn key_field(label: &str) -> Field {
    Field::code("public_key", label, 4)
        .hint("Accepts AOS, Nix, OpenSSH, or PEM public keys.")
        .help("Public key only. Never paste a PRIVATE KEY or .secret file.")
        .placeholder("release-2026:Ed25519:…")
        .required()
        .rule(Rule::MaxLength(2_000))
}

/// Checks the pasted key, leaving a blank field to its own rule.
fn check_key(values: &Values) -> (Option<PublicKey>, Errors) {
    if values.get("public_key").is_empty() {
        return (None, Errors::new());
    }
    match public_key::parse(values.raw("public_key")) {
        Ok(key) => (Some(key), Errors::new()),
        Err(advice) => (None, Errors::from([("public_key".to_string(), advice)])),
    }
}

fn parse_key(values: &Values) -> Result<PublicKey, ActionError> {
    public_key::parse(values.raw("public_key"))
        .map_err(|advice| ActionError::field("public_key", advice))
}

/// Uses the typed name, or the one that came with the key.
fn chosen_name(values: &Values, key: &PublicKey) -> Option<String> {
    values.optional("name").or_else(|| key.name.clone())
}

fn mutation(
    scope: &str,
    name: &str,
    key: &PublicKey,
    version: &str,
    idempotency_key: &str,
) -> pb::PlanSigningKeyMutationRequest {
    pb::PlanSigningKeyMutationRequest {
        scope_key: scope.to_string(),
        name: name.to_string(),
        public_key: key.encoded.clone(),
        public_key_fingerprint: key.fingerprint.clone(),
        custody: "external".to_string(),
        expected_resource_version: version.to_string(),
        idempotency_key: idempotency_key.to_string(),
    }
}

/// Starts a review whose raw plan notes are restated in plain language.
///
/// Each action says what its service warnings mean, so showing both would only
/// repeat them in protocol terms.
fn restated(response: pb::TopologyPlanResponse, summary: String) -> Result<Review, ActionError> {
    let mut review = Review::planned(response, summary)?;
    review.warnings.clear();
    Ok(review)
}

/// Adds a public key.
pub(super) struct EnrollKey;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EnrollKey {
    fn meta(&self) -> Meta {
        meta("signing-enroll", Risk::Review)
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let signing = signing::load(cx).await?;
        let is_cache = matches!(cx.route.scope, ConsoleScope::Cache { .. });
        let mut step = Step::new("")
            .aside(html! {
                p.hint { "Public key only. Never paste a PRIVATE KEY or .secret file." }
                (generate_help(cx))
            })
            .field(key_field("Public key"));
        if signing.scopes.len() > 1 {
            let choices = signing
                .scopes
                .iter()
                .enumerate()
                .map(|(index, scope)| {
                    Choice::new(&scope.key, &scope.label).about(if index == 0 {
                        "Local to this resource."
                    } else {
                        "Shared across owned resources."
                    })
                })
                .collect();
            step = step.field(
                Field::cards("scope", "Scope", choices)
                    .value(&signing.scopes[0].key)
                    .required(),
            );
        }
        step = step.field(
            Field::text("name", "Key name")
                .hint(if is_cache {
                    "Must match key file name. Blank uses key name."
                } else {
                    "Blank uses key name. Letters, numbers, ., _, -."
                })
                .placeholder("release-2026")
                .rule(Rule::MaxLength(64)),
        );
        Ok(Form::new("Add signing key", home(cx)).step(step))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (key, mut errors) = check_key(values);
        let Some(key) = key else {
            return Ok(errors);
        };
        let Some(name) = chosen_name(values, &key) else {
            // The name may simply not have been typed yet; only a submitted
            // form with both fields decides that.
            if values.contains("name") {
                errors.insert(
                    "name".into(),
                    "Key has no embedded name. Enter a key name.".into(),
                );
            }
            return Ok(errors);
        };
        if !public_key::is_name(&name) {
            errors.insert(
                "name".into(),
                "Max 64 chars: letters, numbers, periods, underscores, hyphens.".into(),
            );
        } else if matches!(cx.route.scope, ConsoleScope::Cache { .. })
            && key.name.as_ref().is_some_and(|own| *own != name)
        {
            errors.insert(
                "name".into(),
                format!(
                    "Must match Nix key name “{}”.",
                    key.name.unwrap_or_default()
                ),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let public = parse_key(values)?;
        let name = chosen_name(values, &public)
            .ok_or_else(|| ActionError::field("name", "Enter a key name."))?;
        let scope = signing
            .scopes
            .iter()
            .find(|scope| scope.key == values.get("scope"))
            .or_else(|| signing.scopes.first())
            .ok_or(PageError::NotFound)?;
        if signing
            .keys
            .iter()
            .any(|existing| existing.scope_key == scope.key && existing.name == name)
        {
            return Err(ActionError::field(
                "name",
                format!("Key {name} already exists. Use another name or replace it."),
            ));
        }
        let duplicate = signing
            .keys
            .iter()
            .find(|existing| latest(existing).public_key == public.encoded)
            .map(|existing| existing.name.clone());

        let response = cx
            .svc
            .plan_enroll_signing_key(
                cx.auth(),
                mutation(&scope.key, &name, &public, "absent", key),
            )
            .await?;
        let mut review = restated(response, format!("add signing key {name}."))?
            .change(Change::add("Key", &name))
            .change(Change::add("Scope", &scope.label))
            .change(Change::add("SHA-256 fingerprint", public.fingerprint))
            .consequence("Not enforced until assigned to a target.")
            .consequence("Rotation order: add new key, publish with it, then remove old key.")
            .confirm("Add key");
        if let Some(other) = duplicate {
            review = review.warning(format!("Duplicate public key of {other}."));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let key = cx
            .svc
            .apply_enroll_signing_key(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await
            .map_err(outdated)?
            .signing_key
            .unwrap_or_default();
        Ok(Receipt::done("Key added", home(cx))
            .page(html! {
                (ui::note(Tone::Busy, "Assign key next", html! {
                    p { "Start signing with this key before assigning it to avoid rejected uploads." }
                }))
                (ui::section("Public key", ui::copyable(&signing::public_line(cx, &key))))
            })
            .link("Assign key", cx.action_href_with("signing-use", &[("key", &key.stable_id)])))
    }
}

/// Finds the key a listed row refers to.
fn listed_key<'a>(signing: &'a Signing, values: &Values) -> Result<&'a pb::SigningKey, PageError> {
    signing
        .keys
        .iter()
        .find(|key| key.scope_key == values.get("scope") && key.name == values.get("name"))
        .ok_or(PageError::NotFound)
}

fn key_fields(form: Form, key: &pb::SigningKey) -> Form {
    form.field(Field::hidden("scope", &key.scope_key))
        .field(Field::hidden("name", &key.name))
}

/// Names what relies on a key, one per line.
fn relying(signing: &Signing, key: &pb::SigningKey) -> Vec<String> {
    signing
        .uses
        .iter()
        .filter(|entry| entry.relies_on(key))
        .map(|entry| entry.label.clone())
        .collect()
}

/// Adds a new version of a key and retires the current one.
pub(super) struct ReplaceKey;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ReplaceKey {
    fn meta(&self) -> Meta {
        meta("signing-rotate", Risk::Review)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let signing = signing::load(cx).await?;
        let key = listed_key(&signing, values)?;
        let form = Form::new(format!("Replace {}", key.name), home(cx)).step(
            Step::new("")
                .aside(html! {
                    p.hint { "Rotation order: add new key, publish with it, then remove old key." }
                    (generate_help(cx))
                })
                .field(key_field("New public key")),
        );
        Ok(key_fields(form, key))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let (key, mut errors) = check_key(values);
        let Some(key) = key else {
            return Ok(errors);
        };
        if matches!(cx.route.scope, ConsoleScope::Cache { .. })
            && let Some(own) = key.name.filter(|own| own != values.get("name"))
        {
            errors.insert(
                "public_key".into(),
                format!(
                    "Nix key name “{own}” does not match “{}”. Add as a new key instead.",
                    values.get("name")
                ),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let current = listed_key(&signing, values)?;
        let version = latest(current);
        let public = parse_key(values)?;
        if public.encoded == version.public_key {
            return Err(ActionError::field(
                "public_key",
                "Key matches current version. Paste a new public key.",
            ));
        }
        let response = cx
            .svc
            .plan_rotate_signing_key(
                cx.auth(),
                mutation(
                    &current.scope_key,
                    &current.name,
                    &public,
                    &current.resource_version,
                    key,
                ),
            )
            .await?;

        let mut review = restated(response, format!("replace signing key {}.", current.name))?
            .changes([
                Change::update(
                    "Version",
                    version.generation.to_string(),
                    (version.generation + 1).to_string(),
                ),
                Change::update(
                    "SHA-256 fingerprint",
                    version.public_key_fingerprint,
                    public.fingerprint,
                ),
            ])
            .consequence("Rotation order: add new key, publish with it, then remove old key.")
            .confirm("Replace key");
        let uses = relying(&signing, current);
        if !uses.is_empty() {
            review = review.consequence(format!(
                "Reassign targets when switching signers: {}.",
                uses.join(", ")
            ));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_rotate_signing_key(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await
            .map_err(outdated)?;
        // The key page now lists whatever still has to move.
        Ok(Receipt::done("Key replaced", home(cx)))
    }
}

/// Retires a key without a successor.
pub(super) struct RetireKey;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RetireKey {
    fn meta(&self) -> Meta {
        meta("signing-retire", Risk::Destructive)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let signing = signing::load(cx).await?;
        let key = listed_key(&signing, values)?;
        Ok(Form::new(format!("Retire {}", key.name), home(cx))
            .step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Key", html! { (key.name) }),
                        ("Scope", html! { (signing.owner(key)) }),
                    ]))
                    .field(Field::hidden("scope", &key.scope_key))
                    .field(Field::hidden("name", &key.name)),
            )
            .submit("Continue"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let current = listed_key(&signing, values)?;
        let response = cx
            .svc
            .plan_retire_signing_key(
                cx.auth(),
                pb::PlanRetireSigningKeyRequest {
                    scope_key: current.scope_key.clone(),
                    name: current.name.clone(),
                    expected_resource_version: current.resource_version.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = restated(response, format!("retire signing key {}.", current.name))?
            .changes([Change::update("Status", "Active", "Retired")])
            .consequence("Retired key names cannot be reused.")
            .consequence("Previously signed content remains verifiable.")
            .confirm("Retire key")
            .type_to_confirm(&current.name);
        let uses = relying(&signing, current);
        if !uses.is_empty() {
            review = review.warning(format!(
                "Still assigned to: {}. Remove or reassign these if the key was compromised.",
                uses.join(", ")
            ));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_retire_signing_key(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await
            .map_err(outdated)?;
        Ok(Receipt::done("Key retired", home(cx)))
    }
}

/// Says what is checked once a key is assigned.
fn enforcement(purpose: &str) -> &'static str {
    match purpose {
        "narinfo" => "Rejects cache uploads not signed by this key.",
        "channel_frontier" => {
            "Requires channel updates signed by this key or a trusted registry key."
        }
        _ => "Requires releases signed by this key or a trusted registry key.",
    }
}

/// Warns that the check covers what is already published, not only what comes
/// next. The Hub verifies a registry's content again each time it reads it.
fn existing_content(purpose: &str) -> Option<&'static str> {
    match purpose {
        "narinfo" => None,
        "channel_frontier" => Some(
            "Also verifies current channel position. If unsigned by an accepted key, updates halt until signed.",
        ),
        _ => Some(
            "Also verifies existing releases. Keep older signing keys trusted while their releases remain published.",
        ),
    }
}

async fn plan_use(
    cx: &Cx,
    entry: &Use,
    key: &str,
    generation: u64,
    state: &str,
    idempotency_key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    cx.svc
        .plan_set_signing_key_usage(
            cx.auth(),
            pb::PlanSigningKeyUsageRequest {
                consumer_stable_id: entry.consumer.clone(),
                purpose: entry.purpose.to_string(),
                signing_key_stable_id: key.to_string(),
                signing_key_generation: generation,
                state: state.to_string(),
                expected_resource_version: entry.usage.as_ref().map_or_else(
                    || "absent".to_string(),
                    |usage| usage.resource_version.clone(),
                ),
                idempotency_key: idempotency_key.to_string(),
            },
        )
        .await
}

async fn apply_use(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    cx.svc
        .apply_set_signing_key_usage(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await
        .map_err(outdated)?;
    Ok(Receipt::done(message, home(cx)))
}

fn versioned(name: &str, generation: u64) -> String {
    format!("{name} (v{generation})")
}

/// Describes the current assignment of a use.
fn assigned(signing: &Signing, entry: &Use) -> String {
    entry.assignment().map_or_else(String::new, |usage| {
        let name = signing
            .key(&usage.signing_key_stable_id)
            .map_or("External key", |key| &key.name);
        versioned(name, usage.signing_key_generation)
    })
}

/// Assigns the current version of a key to something that is signed.
pub(super) struct AssignKey;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AssignKey {
    fn meta(&self) -> Meta {
        meta("signing-use", Risk::Review)
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let signing = signing::load(cx).await?;
        let uses = signing
            .uses
            .iter()
            .map(|entry| Choice::new(entry.id(), &entry.label))
            .collect::<Vec<_>>();
        let keys = signing
            .keys
            .iter()
            .filter(|key| signing::is_active(key))
            .map(|key| {
                Choice::new(&key.stable_id, &key.name).about(format!(
                    "{} · v{}",
                    signing.owner(key),
                    latest(key).generation
                ))
            })
            .collect::<Vec<_>>();
        let mut what = Field::select("for", "Target", uses.clone()).required();
        if let [only] = uses.as_slice() {
            what = what.value(&only.value);
        }
        let mut which = Field::cards("key", "Signing key", keys.clone())
            .hint("Uses current key version.")
            .required();
        if let [only] = keys.as_slice() {
            which = which.value(&only.value);
        }
        Ok(Form::new("Assign signing key", home(cx))
            .field(what)
            .field(which))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let entry = signing
            .find_use(values.get("for"))
            .ok_or_else(|| ActionError::field("for", "Select a target."))?;
        let chosen = signing
            .key(values.get("key"))
            .ok_or_else(|| ActionError::field("key", "Select a key."))?;
        let generation = latest(chosen).generation;
        if entry.assignment().is_some_and(|usage| {
            usage.signing_key_stable_id == chosen.stable_id
                && usage.signing_key_generation == generation
        }) {
            return Err(ActionError::field(
                "key",
                "Already assigned. Choose another key.",
            ));
        }
        let response = plan_use(cx, entry, &chosen.stable_id, generation, ACTIVE, key).await?;

        let after = versioned(&chosen.name, generation);
        let before = assigned(&signing, entry);
        let replaces = !before.is_empty();
        let mut review = restated(response, format!("assign key to {}.", entry.label))?
            .change(if replaces {
                Change::update(entry.label.as_str(), before, after.as_str())
                    .unwrap_or_else(|| Change::add(entry.label.as_str(), after.as_str()))
            } else {
                Change::add(entry.label.as_str(), after)
            })
            .consequence(enforcement(entry.purpose))
            .confirm("Assign key");
        if let Some(warning) = existing_content(entry.purpose) {
            review = review.warning(warning);
        }
        if replaces {
            review = review.consequence("Previous key is detached; switch signers simultaneously.");
        }
        if entry.purpose == "narinfo" {
            review = review.consequence("Clients must add the public key to trusted-public-keys.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_use(cx, confirmed, "Key assigned").await
    }
}

/// Detaches whatever key is currently assigned.
pub(super) struct StopChecking;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for StopChecking {
    fn meta(&self) -> Meta {
        meta("signing-stop", Risk::Destructive)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let signing = signing::load(cx).await?;
        let entry = signing
            .find_use(values.get("for"))
            .filter(|entry| entry.assignment().is_some())
            .ok_or(PageError::NotFound)?;
        Ok(Form::new("Remove key assignment", home(cx))
            .step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Target", html! { (entry.label) }),
                        ("Key", html! { (assigned(&signing, entry)) }),
                    ]))
                    .field(Field::hidden("for", entry.id())),
            )
            .submit("Continue"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let entry = signing
            .find_use(values.get("for"))
            .ok_or(PageError::NotFound)?;
        // Detaching names the version in force, which still works after that
        // key has been replaced or retired.
        let usage = entry.assignment().ok_or(PageError::NotFound)?;
        let reusable = signing
            .key(&usage.signing_key_stable_id)
            .is_some_and(|key| {
                signing::is_active(key) && latest(key).generation == usage.signing_key_generation
            });
        let response = plan_use(
            cx,
            entry,
            &usage.signing_key_stable_id,
            usage.signing_key_generation,
            "detached",
            key,
        )
        .await?;
        Ok(restated(
            response,
            format!("remove key assignment for {}.", entry.label),
        )?
        .change(Change::remove(
            entry.label.as_str(),
            assigned(&signing, entry),
        ))
        .consequence(match entry.purpose {
            "narinfo" => "Accepts unsigned cache uploads.",
            "channel_frontier" => "Key no longer verifies this channel.",
            _ => "Key no longer verifies releases.",
        })
        .consequence(if reusable {
            "Key stays active and can be reassigned."
        } else {
            "Superseded version cannot be reassigned."
        })
        .confirm("Remove assignment"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_use(cx, confirmed, "Key assignment removed").await
    }
}
