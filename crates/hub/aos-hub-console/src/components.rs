//! Reusable visual primitives for typed control-plane workflows.
//!
//! Resource pages compose these primitives rather than inventing page-local
//! review, error, empty, and status treatments. In particular, every durable
//! mutation presents the server-issued effects and warnings through
//! [`ReviewedPlanCard`] before invoking apply.

use leptos::prelude::*;
use wasm_bindgen::JsCast;

use aos_hub_ui::HashPresentation;

/// Formats a Unix timestamp in seconds as an explicit UTC date and time.
///
/// Missing or invalid timestamps use the supplied empty-state label.
pub fn format_timestamp(value: i64, missing: &str) -> String {
    if value <= 0 {
        return missing.to_string();
    }
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(value as f64 * 1000.0));
    if !date.get_time().is_finite() {
        return missing.to_string();
    }
    date.to_utc_string()
        .as_string()
        .unwrap_or_else(|| missing.to_string())
}

/// Renders a compact hash with the shared full-value tooltip and copy action.
#[component]
pub fn HashValue(
    /// Complete hash retained for the tooltip and clipboard action.
    value: String,
) -> impl IntoView {
    let presentation = HashPresentation::new(&value);
    let compact = presentation.compact;
    view! {
        <span class="hash-control">
            <span class="hash-value" data-hash-value=value.clone() tabindex="0">
                <code aria-label=value.clone()>{compact}</code>
                <span class="hash-tooltip" role="tooltip">{value.clone()}</span>
            </span>
            <button
                type="button"
                class="hash-copy"
                data-copy-value=value
                aria-label="Copy full hash"
                title="Copy full hash"
            >
                <svg class="hash-copy-icon" aria-hidden="true" viewBox="0 0 16 16">
                    <rect x="5.5" y="5.5" width="7" height="7" rx="1"/>
                    <path d="M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2"/>
                </svg>
                <svg class="hash-copy-done" aria-hidden="true" viewBox="0 0 16 16">
                    <path d="m3 8 3 3 7-7"/>
                </svg>
            </button>
        </span>
    }
}

/// Renders a compact reusable clipboard copy button backed by `app.js`.
#[component]
pub fn CopyButton(
    /// Exact text copied to the clipboard when clicked.
    value: String,
    /// Visible button text before copying.
    #[prop(default = "Copy")]
    label: &'static str,
    /// Accessible label describing what is copied.
    #[prop(default = "Copy value")]
    aria_label: &'static str,
) -> impl IntoView {
    view! {
        <button
            type="button"
            class="hash-copy copy-btn"
            data-copy-value=value
            aria-label=aria_label
            title=aria_label
        >
            {label}
        </button>
    }
}

/// Renders a structured endpoint probe configuration editor with an optional
/// raw JSON toggle for custom provider inspection.
#[component]
pub fn ProviderProbeEditor(
    /// Canonical JSON probe string synced with the parent form.
    probe_ref: RwSignal<String>,
    /// Whether the probe is required before review.
    #[prop(default = false)]
    required: bool,
) -> impl IntoView {
    let initial = crate::formatting::decode_provider_probe(&probe_ref.get_untracked());
    let has_unparsed_raw = initial.is_none() && !probe_ref.get_untracked().trim().is_empty();
    let provider = RwSignal::new(
        initial
            .as_ref()
            .map(|draft| draft.provider.clone())
            .unwrap_or_else(|| "native_file".to_string()),
    );
    let signer_secret_ref = RwSignal::new(
        initial
            .as_ref()
            .map(|draft| draft.signer_secret_ref.clone())
            .unwrap_or_default(),
    );
    let public_key = RwSignal::new(
        initial
            .as_ref()
            .map(|draft| draft.public_key.clone())
            .unwrap_or_default(),
    );
    let advanced_json = RwSignal::new(has_unparsed_raw);
    let probe_error = RwSignal::new(None::<String>);

    let sync_from_structured = move || {
        let secret = signer_secret_ref.get_untracked();
        let pubkey = public_key.get_untracked();
        if secret.trim().is_empty() && pubkey.trim().is_empty() {
            probe_ref.set(String::new());
            probe_error.set(None);
            return;
        }
        let draft = crate::formatting::ProviderProbeDraft {
            provider: provider.get_untracked(),
            signer_secret_ref: secret,
            public_key: pubkey,
        };
        match crate::formatting::encode_provider_probe(&draft) {
            Ok(encoded) => {
                probe_ref.set(encoded);
                probe_error.set(None);
            }
            Err(detail) => {
                // Never retain stale valid JSON when structured fields are
                // partially cleared or incomplete.
                probe_ref.set(String::new());
                probe_error.set(Some(detail));
            }
        }
    };

    view! {
        <fieldset class="choice-field full-field">
            <legend>"Provider probe"</legend>
            <label class="checkbox-field">
                <input
                    type="checkbox"
                    prop:checked=move || advanced_json.get()
                    on:change=move |event| {
                        let checked = event_target_checked(&event);
                        if !checked {
                            let raw = probe_ref.get_untracked();
                            if raw.trim().is_empty() {
                                signer_secret_ref.set(String::new());
                                public_key.set(String::new());
                                probe_error.set(None);
                                advanced_json.set(false);
                            } else if let Some(parsed) = crate::formatting::decode_provider_probe(&raw) {
                                provider.set(parsed.provider);
                                signer_secret_ref.set(parsed.signer_secret_ref);
                                public_key.set(parsed.public_key);
                                probe_error.set(None);
                                advanced_json.set(false);
                            } else {
                                probe_error.set(Some(
                                    "Fix or clear the raw probe JSON before switching back to structured fields."
                                        .to_string(),
                                ));
                                advanced_json.set(true);
                                if let Some(input) = event
                                    .target()
                                    .and_then(|target| target.dyn_into::<leptos::web_sys::HtmlInputElement>().ok())
                                {
                                    input.set_checked(true);
                                }
                            }
                        } else {
                            probe_error.set(None);
                            advanced_json.set(true);
                        }
                    }
                />
                <span>"Edit raw probe JSON (advanced)"</span>
            </label>
            {move || probe_error.get().map(|detail| view! {
                <p class="field-note" role="alert">{detail}</p>
            })}
            {move || if advanced_json.get() {
                view! {
                    <label class="full-field">
                        <span>"Probe configuration JSON"</span>
                        <textarea
                            rows="3"
                            required=required
                            placeholder=r#"{"provider":"native_file","signerSecretRef":"probe-key","publicKey":"..."}"#
                            prop:value=move || probe_ref.get()
                            on:input=move |event| {
                                probe_error.set(None);
                                probe_ref.set(event_target_value(&event));
                            }
                        ></textarea>
                    </label>
                }.into_any()
            } else {
                view! {
                    <label>
                        <span>"Probe signer provider"</span>
                        <select
                            prop:value=move || provider.get()
                            on:change=move |event| {
                                provider.set(event_target_value(&event));
                                sync_from_structured();
                            }
                        >
                            <option value="native_file">"Native file signer (native_file)"</option>
                            <option value="worker_secret">"Worker secret signer (worker_secret)"</option>
                            <option value="external">"External signer (external)"</option>
                        </select>
                    </label>
                    <label>
                        <span>"Signer secret reference"</span>
                        <input
                            required=required
                            placeholder="probe-signing-key"
                            prop:value=move || signer_secret_ref.get()
                            on:input=move |event| {
                                signer_secret_ref.set(event_target_value(&event));
                                sync_from_structured();
                            }
                        />
                    </label>
                    <label class="full-field">
                        <span>"Probe Ed25519 public key (base64url)"</span>
                        <input
                            required=required
                            placeholder="Unpadded base64url 32-byte Ed25519 public key"
                            prop:value=move || public_key.get()
                            on:input=move |event| {
                                public_key.set(event_target_value(&event));
                                sync_from_structured();
                            }
                        />
                        <small>"Encoded automatically into the exact canonical probe JSON Hub verifies."</small>
                    </label>
                }.into_any()
            }}
        </fieldset>
    }
}

/// Renders a complete shell command with the shared clipboard enhancement.
#[component]
pub fn CopyableCommand(
    /// Human-facing name for the client that runs the command.
    client: &'static str,
    /// Complete command retained as both selectable text and clipboard data.
    command: String,
    /// Accessible description of the command's purpose.
    #[prop(default = "pull command")]
    action: &'static str,
) -> impl IntoView {
    view! {
        <div class="copy-row container-pull-command">
            <span>{client}</span>
            <code class="merge-cmd">{command.clone()}</code>
            <button
                type="button"
                class="hash-copy copy-btn"
                data-copy-value=command
                aria-label=format!("Copy {client} {action}")
            >
                "copy"
            </button>
        </div>
    }
}

/// Renders secondary guidance through the shared attached-help popover.
///
/// The concise heading remains visible while the explanation stays available
/// on hover, keyboard focus, or click. The `title` attribute provides a native
/// fallback when JavaScript is unavailable.
#[component]
pub fn HelpTooltip(
    /// Human-readable name for the concept being explained.
    term: &'static str,
    /// Concise explanation shown in the help card.
    summary: &'static str,
) -> impl IntoView {
    view! {
        <span class="help">
            <button
                type="button"
                class="help-mark"
                aria-label=format!("About {term}")
                aria-expanded="false"
                title=summary
            >
                "?"
            </button>
            <span class="help-card" role="tooltip">
                <span class="help-head">
                    {term}
                    <span class="help-tag">"about"</span>
                </span>
                <span class="help-sum">{summary}</span>
            </span>
        </span>
    }
}

/// Renders one compact lifecycle or health state.
#[component]
pub fn StatusBadge(
    /// Stable machine state rendered as visible text.
    state: String,
    /// Whether the state is healthy or complete.
    #[prop(default = false)]
    positive: bool,
) -> impl IntoView {
    let class = if positive {
        "status-badge positive"
    } else {
        "status-badge"
    };
    view! { <span class=class>{state}</span> }
}

/// Renders a bounded error adjacent to the action that failed.
#[component]
pub fn InlineError(
    /// User-safe failure detail returned by the typed transport.
    detail: String,
) -> impl IntoView {
    view! {
        <div class="inline-error" role="alert">
            <strong>"Request failed"</strong>
            <p>{detail}</p>
        </div>
    }
}

/// Renders an intentional empty inventory with one optional next action.
#[component]
pub fn EmptyState(
    /// Concise empty-state heading.
    title: String,
    /// Explanation of what the resource represents.
    detail: String,
    /// Optional action label.
    action_label: Option<String>,
    /// Optional action callback.
    action: Option<Callback<()>>,
) -> impl IntoView {
    view! {
        <div class="empty-state">
            <h2>{title}</h2>
            <p>{detail}</p>
            {action_label.zip(action).map(|(label, action)| view! {
                <button class="button" type="button" on:click=move |_| action.run(())>{label}</button>
            })}
        </div>
    }
}

/// Presents the immutable server-issued effects before an explicit apply.
#[component]
pub fn ReviewedPlanCard(
    /// Exact plan returned by the planning API.
    plan: aos_hub_api::TopologyPlan,
    /// Whether an apply request is currently in flight.
    applying: bool,
    /// Explicit apply action for this exact plan and confirmation hash.
    on_apply: Callback<()>,
    /// Action that discards the current plan and returns to editing.
    on_cancel: Callback<()>,
    /// Names the result of applying this plan, such as creating a draft.
    #[prop(default = "Apply plan")]
    action_label: &'static str,
) -> impl IntoView {
    let apply_label = if applying {
        "Applying…"
    } else {
        action_label
    };
    view! {
        <section class="panel review-card" aria-labelledby="review-plan-title">
            <div class="review-heading">
                <div>
                    <p class="section-kicker">"Immutable review"</p>
                    <h2 id="review-plan-title">"Confirm these effects"</h2>
                </div>
                <code>{plan.plan_id}</code>
            </div>
            <div class="review-columns">
                <div>
                    <h3>"Effects"</h3>
                    <ul>
                        {plan.effects.into_iter().map(|effect| view! { <li class="plan-effect">{effect}</li> }).collect_view()}
                    </ul>
                </div>
                {(!plan.warnings.is_empty()).then(|| view! {
                    <div class="warning-list">
                        <h3>"Warnings"</h3>
                        <ul>
                            {plan.warnings.into_iter().map(|warning| view! { <li>{warning}</li> }).collect_view()}
                        </ul>
                    </div>
                })}
            </div>
            <div class="review-actions">
                <button class="secondary-button" type="button" disabled=applying on:click=move |_| on_cancel.run(())>
                    "Back to editor"
                </button>
                <button class="button" type="button" disabled=applying on:click=move |_| on_apply.run(())>
                    {apply_label}
                </button>
            </div>
        </section>
    }
}

/// Renders an optional inline error and reviewed plan card for a pending mutation.
#[component]
pub fn PlanReview(
    /// Pending server-issued plan awaiting confirmation.
    pending: RwSignal<Option<crate::mutation::PendingPlan>>,
    /// Whether an apply request is currently in flight.
    busy: RwSignal<bool>,
    /// Explicit apply callback for the active reviewed plan.
    on_apply: Callback<()>,
    /// Optional inline error signal rendered directly above the review card.
    #[prop(optional)]
    error: Option<RwSignal<Option<String>>>,
    /// Action button label shown on the review card.
    #[prop(default = "Apply plan")]
    action_label: &'static str,
) -> impl IntoView {
    view! {
        {move || {
            error
                .and_then(|signal| signal.get())
                .map(|detail| view! { <InlineError detail=detail/> })
        }}
        {move || pending.get().map(|reviewed| view! {
            <ReviewedPlanCard
                plan=reviewed.plan
                applying=busy.get()
                on_apply=on_apply
                on_cancel=Callback::new(move |()| pending.set(None))
                action_label=action_label
            />
        })}
    }
}
