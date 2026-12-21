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
        details open {
            summary { "Don't have a key pair yet?" }
            p { "Run this on the machine that signs, never on a shared one. It writes two files." }
            (ui::copyable(command))
            p { "Paste the contents of the public file here. Keep the other file secret: the Hub never needs it, and nobody can recover it for you." }
            @if matches!(cx.route.scope, ConsoleScope::Registry { .. }) {
                p { "If you already publish with the aos registry tools, " code { "apr keys list" } " shows the public keys you have." }
            }
        }
    }
}

fn key_field(label: &str) -> Field {
    Field::code("public_key", label, 4)
        .hint("Paste the whole line. AOS, Nix, OpenSSH, and PEM formats all work.")
        .help("Only the public half belongs here. If the text says PRIVATE KEY, or came from a .secret file, it's the wrong one.")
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
        let mut naming = Step::new("Name");
        if signing.scopes.len() > 1 {
            let choices = signing
                .scopes
                .iter()
                .enumerate()
                .map(|(index, scope)| {
                    Choice::new(&scope.key, &scope.label).about(if index == 0 {
                        "Usable only here."
                    } else {
                        "Usable by everything it owns, so one key can sign for several."
                    })
                })
                .collect();
            naming = naming.field(
                Field::cards("scope", "Who does this key belong to?", choices)
                    .value(&signing.scopes[0].key)
                    .required(),
            );
        }
        let is_cache = matches!(cx.route.scope, ConsoleScope::Cache { .. });
        Ok(Form::new("Add a signing key", home(cx))
            .intro("The Hub uses the public key to check signatures. The private key stays with you.")
            .step(
                Step::new("Public key")
                    .aside(generate_help(cx))
                    .field(key_field("Public key")),
            )
            .step(naming.field(
                Field::text("name", "Key name")
                    .hint(if is_cache {
                        "Must match the name inside the key file, because Nix writes it into every signature. Leave blank to use that name."
                    } else {
                        "Leave blank to use the name that came with the key. Letters, numbers, periods, underscores, and hyphens."
                    })
                    .placeholder("release-2026")
                    .rule(Rule::MaxLength(64)),
            )))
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
                    "This key has no name of its own, so enter one.".into(),
                );
            }
            return Ok(errors);
        };
        if !public_key::is_name(&name) {
            errors.insert(
                "name".into(),
                "Use up to 64 letters, numbers, periods, underscores, or hyphens.".into(),
            );
        } else if matches!(cx.route.scope, ConsoleScope::Cache { .. })
            && key.name.as_ref().is_some_and(|own| *own != name)
        {
            errors.insert(
                "name".into(),
                format!(
                    "Nix will sign as “{}”, so this name must be the same.",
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
            .ok_or_else(|| ActionError::field("name", "Enter a name for this key."))?;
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
                format!(
                    "There is already a key called {name}. Choose another name, or replace that key from the list."
                ),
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
        let mut review = restated(response, format!("add the public key {name}."))?
            .change(Change::add("Key", &name))
            .change(Change::add("Belongs to", &scope.label))
            .change(Change::add("Fingerprint (SHA-256)", public.fingerprint))
            .consequence("Adding a key doesn't check anything yet. Assign it next.")
            .consequence("The private key stays outside the Hub.")
            .confirm("Add key");
        if let Some(other) = duplicate {
            review = review.warning(format!("this is the same key as {other}"));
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
                (ui::note(Tone::Busy, "One more step", html! {
                    p { "Nothing is checked against this key until you assign it. Start signing with it first, so nothing you publish is refused." }
                }))
                (ui::section("Share the public key", "People who verify your content themselves need this line. It's safe to publish.", ui::copyable(&signing::public_line(cx, &key))))
            })
            .link("Assign this key", cx.action_href_with("signing-use", &[("key", &key.stable_id)])))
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
        let form = Form::new(format!("Replace {}", key.name), home(cx))
            .intro("Add a new version of this key. Everything the old version verifies keeps working until you move it.")
            .step(
                Step::new("New public key")
                    .aside(generate_help(cx))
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
                    "Nix will sign as “{own}”, but this key is called “{}”. Add it as a new key instead.",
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
                "This is the key already in use. Create a new key pair and paste its public half.",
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

        let mut review = restated(response, format!("replace the key {}.", current.name))?
            .changes([
                Change::update(
                    "Version",
                    version.generation.to_string(),
                    (version.generation + 1).to_string(),
                ),
                Change::update(
                    "Fingerprint (SHA-256)",
                    version.public_key_fingerprint,
                    public.fingerprint,
                ),
            ])
            .consequence("Content signed with the old key can still be verified.")
            .confirm("Replace key");
        let uses = relying(&signing, current);
        review = if uses.is_empty() {
            review.consequence("Nothing here relies on this key, so there is nothing to move.")
        } else {
            review
                .consequence(format!(
                    "These stay on the old version until you move them: {}.",
                    uses.join(", ")
                ))
                .consequence("Keep signing with the old private key until you do.")
        };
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
        Ok(key_fields(
            Form::new(format!("Retire {}", key.name), home(cx))
                .intro("A retired key can't be assigned or replaced again, and its name can't be reused here.")
                .submit("Continue"),
            key,
        ))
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
        let mut review = restated(
            response,
            format!("retire the key {} for good.", current.name),
        )?
        .changes([Change::update("Status", "Active", "Retired")])
        .consequence("Content it signed can still be verified.")
        .confirm("Retire key")
        .type_to_confirm(&current.name);
        let uses = relying(&signing, current);
        if !uses.is_empty() {
            review = review.warning(format!(
                "retiring doesn't stop the Hub accepting this key for: {}. If the private key has leaked, choose “Stop checking” or assign another key for each of them",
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
        "narinfo" => {
            "From now on, uploads to this cache are refused unless they're signed by this key."
        }
        "channel_frontier" => {
            "From now on, every move of this channel must be signed by this key or by one of the registry's trusted keys."
        }
        _ => {
            "From now on, every release must be signed by this key or by one of the registry's trusted keys."
        }
    }
}

/// Warns that the check covers what is already published, not only what comes
/// next. The Hub verifies a registry's content again each time it reads it.
fn existing_content(purpose: &str) -> Option<&'static str> {
    match purpose {
        "narinfo" => None,
        "channel_frontier" => Some(
            "this also covers the channel's current position. If that isn't signed by an accepted key, the Hub stops taking in updates until it is, and visitors keep seeing the last version that worked",
        ),
        _ => Some(
            "this also covers releases you've already published. If one isn't signed by an accepted key, the Hub stops taking in updates, and visitors keep seeing the last version that worked. Keep the key that signed older releases among the registry's trusted keys",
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
    format!("{name}, version {generation}")
}

/// Describes the current assignment of a use.
fn assigned(signing: &Signing, entry: &Use) -> String {
    entry.assignment().map_or_else(String::new, |usage| {
        let name = signing
            .key(&usage.signing_key_stable_id)
            .map_or("A key you can't view", |key| &key.name);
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
                    "{}, version {}",
                    signing.owner(key),
                    latest(key).generation
                ))
            })
            .collect::<Vec<_>>();
        let mut what = Field::select("for", "What should be checked?", uses.clone()).required();
        if let [only] = uses.as_slice() {
            what = what.value(&only.value);
        }
        let mut which = Field::cards("key", "Which key signs it?", keys.clone())
            .hint("The key's current version is used.")
            .required();
        if let [only] = keys.as_slice() {
            which = which.value(&only.value);
        }
        Ok(Form::new("Assign a signing key", home(cx))
            .intro("The Hub checks signatures against the key you choose.")
            .field(what)
            .field(which))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let signing = signing::load(cx).await?;
        let entry = signing
            .find_use(values.get("for"))
            .ok_or_else(|| ActionError::field("for", "Choose what should be checked."))?;
        let chosen = signing
            .key(values.get("key"))
            .ok_or_else(|| ActionError::field("key", "Choose a key."))?;
        let generation = latest(chosen).generation;
        if entry.assignment().is_some_and(|usage| {
            usage.signing_key_stable_id == chosen.stable_id
                && usage.signing_key_generation == generation
        }) {
            return Err(ActionError::field(
                "key",
                "This key is already assigned here. Choose another to make a change.",
            ));
        }
        let response = plan_use(cx, entry, &chosen.stable_id, generation, ACTIVE, key).await?;

        let after = versioned(&chosen.name, generation);
        let before = assigned(&signing, entry);
        let replaces = !before.is_empty();
        let mut review = restated(
            response,
            format!("change which key signs: {}.", entry.label),
        )?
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
            review = review.consequence(
                "The previous key is no longer accepted through this assignment. Switch the machine that signs at the same time.",
            );
        }
        if entry.purpose == "narinfo" {
            review = review.consequence(
                "People who use this cache must add the new public key to trusted-public-keys, or their machines will ignore it.",
            );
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
        Ok(Form::new("Stop checking signatures", home(cx))
            .intro(format!("Remove the key assigned to: {}.", entry.label))
            .field(Field::hidden("for", entry.id()))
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
            format!("stop checking signatures for: {}.", entry.label),
        )?
        .change(Change::remove(
            entry.label.as_str(),
            assigned(&signing, entry),
        ))
        .consequence(match entry.purpose {
            "narinfo" => "Uploads to this cache will be accepted without a signature.",
            "channel_frontier" => {
                "This key no longer counts as proof for this channel. Unless the registry requires signatures, unsigned moves will be accepted."
            }
            _ => {
                "This key no longer counts as proof for releases. Unless the registry requires signatures, unsigned releases will be accepted."
            }
        })
        .consequence(if reusable {
            "The key itself stays available, and you can assign it again."
        } else {
            "This version of the key is no longer current, so it can't be assigned again."
        })
        .confirm("Stop checking"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_use(cx, confirmed, "Signature check removed").await
    }
}
