//! HTTP handling for management pages and guided changes.

use std::sync::Arc;

use aos_hub_model::clock::{Instant, now_unix_secs};
use aos_hub_ui::{ConsoleRoute, ConsoleScope};
use axum::Json;
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Html, html};

use crate::web::console::handlers::session::{
    Session, cookie_value, require_session_with_return, route_permissions,
};
use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render::{SessionIndicator, StateLine, urlencode};
use crate::web::csrf::verify_csrf_token;
use crate::web::shell::{self, Document};

use super::action::{Action, Confirmed, Receipt, Review, Risk};
use super::cx::Cx;
use super::form::{Errors, Form};
use super::pages::{self, Page};
use super::problem::{ActionError, PageError, Problem, Recovery};
use super::values::Values;

/// Cookie carrying the outcome message across the redirect after a change.
const FLASH_COOKIE: &str = "aos_flash";

/// Serves one management page or one step of a guided change.
///
/// The caller has already matched the path and method against the route
/// manifest.
pub(crate) async fn serve(
    deps: ConsoleDeps,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let action_route = ConsoleRoute::resolve_action(uri.path());
    let Some((route, action_key)) = action_route
        .map(|(route, key)| (route, Some(key)))
        .or_else(|| ConsoleRoute::resolve(uri.path()).map(|route| (route, None)))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let return_to = uri
        .path_and_query()
        .map_or_else(|| uri.path(), axum::http::uri::PathAndQuery::as_str);
    let session = match require_session_with_return(&deps, &headers, Some(return_to)).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let cx = match context(deps, route, &uri, &session, started).await {
        Ok(cx) => cx,
        Err(error) => return super::super::handlers::session::internal(error),
    };
    let flash = cookie_value(&headers, FLASH_COOKIE)
        .map(|value| decode(&value))
        .filter(|message| !message.is_empty());

    let result = match action_key {
        Some(key) => serve_action(&cx, &session, &key, method, &body).await,
        None => serve_page(&cx, flash.as_deref()).await,
    };
    let mut response = result.unwrap_or_else(|error| problem_page(&cx, &error));
    if flash.is_some() {
        append_cookie(
            &mut response,
            &format!("{FLASH_COOKIE}=; Path=/; Max-Age=0"),
        );
    }
    response
}

async fn context(
    deps: ConsoleDeps,
    route: ConsoleRoute,
    uri: &Uri,
    session: &Session,
    started: Instant,
) -> anyhow::Result<Cx> {
    let svc = deps
        .control
        .as_ref()
        .map(Arc::clone)
        .ok_or_else(|| anyhow::anyhow!("the management service is not configured"))?;
    let grants = session.grants(&deps.db).await?;
    let path = route.href(route.page);
    let permissions = route_permissions(&deps.db, &grants, Some(&path)).await?;
    let bearer = session.api_bearer(&deps)?;
    Ok(Cx::new(
        svc,
        deps,
        route,
        Values::from_query(uri.query().unwrap_or_default()),
        session.email.clone(),
        session.csrf(),
        started,
        bearer,
        permissions,
    ))
}

/// Requires access to the scope, then the specific permission.
///
/// A viewer with no permissions at all gets the same answer for a resource that
/// exists and one that doesn't, so probing names reveals nothing.
fn authorize(cx: &Cx, permission: &'static str) -> Result<(), PageError> {
    if cx.allows(permission) {
        return Ok(());
    }
    let hides_existence = matches!(
        cx.route.scope,
        ConsoleScope::Organization { .. }
            | ConsoleScope::Registry { .. }
            | ConsoleScope::Cache { .. }
    );
    if cx.permissions().is_empty() && hides_existence {
        Err(PageError::NotFound)
    } else {
        Err(PageError::Denied(permission))
    }
}

async fn serve_page(cx: &Cx, flash: Option<&str>) -> Result<Response, PageError> {
    authorize(cx, cx.route.page.navigation_permission())?;
    let page = pages::page(cx).await?;
    Ok(html_response(StatusCode::OK, cx, &page, flash))
}

fn problem_page(cx: &Cx, error: &PageError) -> Response {
    let problem = Problem::from_page(error);
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let page = Page::new(
        problem.title.clone(),
        html! {
            (problem.alert())
            div.form-actions {
                @if problem.recovery == Recovery::TryAgain {
                    a.button href=(cx.route.href(cx.route.page)) { "Try again" }
                }
                a.button.secondary href="/-/orgs" { "Your organizations" }
                a.button.quiet href="/" { "Browse registries" }
            }
        },
    );
    html_response(status, cx, &page, None)
}

async fn serve_action(
    cx: &Cx,
    session: &Session,
    key: &str,
    method: Method,
    body: &Bytes,
) -> Result<Response, PageError> {
    let action = pages::action(cx, key).ok_or(PageError::NotFound)?;
    let meta = action.meta();
    authorize(cx, meta.permission)?;

    if method == Method::GET {
        let field = cx.query.get("_suggest");
        if !field.is_empty() {
            let suggestions = action
                .suggest(cx, field, cx.query.get("_q"), &cx.query)
                .await?;
            return Ok(Json(suggestions).into_response());
        }
        let form = action.form(cx, &cx.query).await?;
        // With nothing to fill in, the script goes straight to the review.
        // Quick changes apply without one, so opening a link must never submit
        // them: another site could then change something by linking here.
        let skips_to_review = form.only_confirms() && meta.risk != Risk::Quick;
        return Ok(form_page(
            cx,
            &form,
            &cx.query,
            &Errors::new(),
            None,
            skips_to_review,
        ));
    }

    let mut values = Values::from_body(body);
    if !verify_csrf_token(&session.secret, values.get("csrf")) {
        // A different tab signed in as someone else, or the page is very old.
        let problem = Problem {
            status: 403,
            title: "This page is out of date".into(),
            advice: "Nothing was changed. You've signed in again since opening it, so reload the page and continue.".into(),
            detail: None,
            recovery: Recovery::Leave,
        };
        let form = action.form(cx, &values).await?;
        return Ok(form_page(
            cx,
            &form,
            &values,
            &Errors::new(),
            Some(&problem),
            false,
        ));
    }
    let intent = values.get("_intent").to_string();
    let confirmed = Confirmed {
        plan_id: values.get("_plan").to_string(),
        confirmation_hash: values.get("_hash").to_string(),
        idempotency_key: values.get("_idem").to_string(),
    };
    // The browser enforces this too, but not every client honours `pattern`.
    let mistyped = intent == "apply" && values.get("_typed") != values.get("_name");
    values = without_control_fields(&values);
    let form = action.form(cx, &values).await?;

    match intent.as_str() {
        "check" => {
            let errors = all_errors(cx, action, &form, &values).await?;
            Ok(Json(errors).into_response())
        }
        "apply" if mistyped => {
            let problem = Problem {
                status: 422,
                title: "The name you typed doesn't match".into(),
                advice: "Nothing was changed. Review the change again and type the name exactly."
                    .into(),
                detail: None,
                recovery: Recovery::ReviewAgain,
            };
            Ok(apply_problem_page(cx, &form, &values, &confirmed, &problem))
        }
        "apply" => apply(cx, action, &form, &values, &confirmed).await,
        "edit" => Ok(form_page(cx, &form, &values, &Errors::new(), None, false)),
        _ => review(cx, action, &form, &values).await,
    }
}

async fn all_errors(
    cx: &Cx,
    action: &dyn Action,
    form: &Form,
    values: &Values,
) -> Result<Errors, PageError> {
    let mut errors = form.check(values);
    for (field, message) in action.check(cx, values).await? {
        // A field's own rule explains the more basic mistake, so it wins.
        errors.entry(field).or_insert(message);
    }
    Ok(errors)
}

async fn review(
    cx: &Cx,
    action: &dyn Action,
    form: &Form,
    values: &Values,
) -> Result<Response, PageError> {
    let errors = all_errors(cx, action, form, values).await?;
    if !errors.is_empty() {
        return Ok(form_page(cx, form, values, &errors, None, false));
    }

    // A fresh key per review: reusing one across edited drafts would conflict.
    let key = format!("web-{}-{}", action.meta().key, uuid::Uuid::new_v4());
    let review = match action.plan(cx, values, &key).await {
        Ok(review) => review,
        Err(ActionError::Field(field, message)) => {
            let errors = Errors::from([(field.to_string(), message)]);
            return Ok(form_page(cx, form, values, &errors, None, false));
        }
        Err(ActionError::Page(error)) => {
            let problem = Problem::from_page(&error);
            return Ok(form_page(
                cx,
                form,
                values,
                &Errors::new(),
                Some(&problem),
                false,
            ));
        }
    };

    if action.meta().risk == Risk::Quick && review.is_uneventful() {
        let confirmed = Confirmed {
            plan_id: review.plan.plan_id.clone(),
            confirmation_hash: review.plan.confirmation_hash.clone(),
            idempotency_key: key,
        };
        return apply(cx, action, form, values, &confirmed).await;
    }
    Ok(review_page(cx, action, form, values, &review, &key))
}

async fn apply(
    cx: &Cx,
    action: &dyn Action,
    form: &Form,
    values: &Values,
    confirmed: &Confirmed,
) -> Result<Response, PageError> {
    match action.apply(cx, values, confirmed).await {
        Ok(receipt) => Ok(outcome(cx, &receipt)),
        Err(error) => {
            let problem = Problem::from_rpc(&error);
            Ok(apply_problem_page(cx, form, values, confirmed, &problem))
        }
    }
}

fn outcome(cx: &Cx, receipt: &Receipt) -> Response {
    #[allow(unused_mut)]
    let mut response = if let Some(body) = &receipt.body {
        let mut page = Page::new(
            receipt.message.clone(),
            html! {
                (body)
                div.form-actions {
                    @for (index, (label, href)) in receipt.links.iter().enumerate() {
                        a.button.secondary[index > 0] href=(href) { (label) }
                    }
                    a.button.secondary href=(receipt.next) { "Done" }
                }
            },
        );
        page.focused = true;
        page.section.clone_from(&receipt.next);
        html_response(StatusCode::OK, cx, &page, None)
    } else {
        let mut response = Redirect::to(&receipt.next).into_response();
        let secure = if cx.deps.external_url.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        append_cookie(
            &mut response,
            &format!(
                "{FLASH_COOKIE}={}; Path=/; Max-Age=60; HttpOnly; SameSite=Lax{secure}",
                urlencode(&receipt.message)
            ),
        );
        response
    };
    #[cfg(target_arch = "wasm32")]
    response.headers_mut().insert(
        header::HeaderName::from_static("x-aos-state-changed"),
        HeaderValue::from_static("1"),
    );
    response
}

fn form_page(
    cx: &Cx,
    form: &Form,
    values: &Values,
    errors: &Errors,
    problem: Option<&Problem>,
    skips_to_review: bool,
) -> Response {
    let status = problem.map_or(if errors.is_empty() { 200 } else { 422 }, |problem| {
        problem.status
    });
    let mut page = Page::new(
        form.title.clone(),
        html! {
            @if let Some(problem) = problem { (problem.alert()) }
            div data-auto-review[skips_to_review] { (form.render(&cx.csrf, values, errors)) }
        },
    );
    page.focused = true;
    page.section.clone_from(&form.cancel);
    html_response(
        StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
        cx,
        &page,
        None,
    )
}

/// Renders the draft as hidden fields, leaving out secrets.
fn carried_draft(cx: &Cx, form: &Form, values: &Values) -> Html {
    html! {
        input type="hidden" name="csrf" value=(cx.csrf);
        @for (name, value) in values.pairs() {
            @if !form.is_secret(name) { input type="hidden" name=(name) value=(value); }
        }
    }
}

fn confirmation_fields(confirmed: &Confirmed) -> Html {
    html! {
        input type="hidden" name="_plan" value=(confirmed.plan_id);
        input type="hidden" name="_hash" value=(confirmed.confirmation_hash);
        input type="hidden" name="_idem" value=(confirmed.idempotency_key);
    }
}

fn review_page(
    cx: &Cx,
    action: &dyn Action,
    form: &Form,
    values: &Values,
    review: &Review,
    key: &str,
) -> Response {
    let confirmed = Confirmed {
        plan_id: review.plan.plan_id.clone(),
        confirmation_hash: review.plan.confirmation_hash.clone(),
        idempotency_key: key.to_string(),
    };
    let destructive = action.meta().risk == Risk::Destructive;
    let remaining = review.plan.expires_at.saturating_sub(now_unix_secs());
    let mut page = Page::new(
        format!("Review: {}", form.title),
        html! {
            (review.render())
            form.review-confirm method="post" data-swap-form {
                (carried_draft(cx, form, values))
                (confirmation_fields(&confirmed))
                @if review.blockers.is_empty() {
                    @if let Some(name) = &review.type_to_confirm {
                        div.field {
                            label.field-label for="confirm-name" { "Type " strong { (name) } " to confirm" }
                            input type="hidden" name="_name" value=(name);
                            input.input id="confirm-name" name="_typed" type="text" autocomplete="off" spellcheck="false"
                                autocapitalize="none" pattern=(literal_pattern(name)) title=(format!("Type {name} exactly")) required;
                        }
                    }
                }
                div.form-actions {
                    @if review.blockers.is_empty() {
                        button.button.danger[destructive] type="submit" name="_intent" value="apply" { (review.confirm) }
                    } @else {
                        button.button type="submit" name="_intent" value="review" { "Check again" }
                    }
                    @if !form.only_confirms() {
                        button.button.secondary type="submit" name="_intent" value="edit" formnovalidate { "Back to editing" }
                    }
                    a.button.quiet href=(form.cancel) { "Cancel" }
                }
                @if review.plan.expires_at > 0 && remaining > 0 {
                    p.dim data-expires=(remaining) { "Valid for " (super::ui::duration((remaining / 60).max(1) * 60)) "." }
                }
                @if form.has_secrets() {
                    p.dim { "For safety, going back clears any secret you entered." }
                }
            }
        },
    );
    page.focused = true;
    page.section.clone_from(&form.cancel);
    html_response(StatusCode::OK, cx, &page, None)
}

fn apply_problem_page(
    cx: &Cx,
    form: &Form,
    values: &Values,
    confirmed: &Confirmed,
    problem: &Problem,
) -> Response {
    let mut page = Page::new(
        form.title.clone(),
        html! {
            (problem.alert())
            form method="post" data-swap-form {
                (carried_draft(cx, form, values))
                (confirmation_fields(confirmed))
                div.form-actions {
                    @match problem.recovery {
                        Recovery::TryAgain => button.button type="submit" name="_intent" value="apply" { "Try again" },
                        Recovery::ReviewAgain if !form.has_secrets() => {
                            button.button type="submit" name="_intent" value="review" { "Review again" }
                        }
                        _ => {}
                    }
                    @if !form.only_confirms() {
                        button.button.secondary type="submit" name="_intent" value="edit" { "Back to editing" }
                    }
                    a.button.quiet href=(form.cancel) { "Cancel" }
                }
            }
        },
    );
    page.focused = true;
    page.section.clone_from(&form.cancel);
    html_response(
        StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        cx,
        &page,
        None,
    )
}

/// Escapes a name for the HTML `pattern` attribute, which is a regex.
fn literal_pattern(name: &str) -> String {
    let mut pattern = String::with_capacity(name.len());
    for character in name.chars() {
        // Browsers compile patterns with the `v` flag, where these are special.
        if "\\^$.*+?()[]{}|/-&~!#%,:;<=>@`".contains(character) {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern
}

fn without_control_fields(values: &Values) -> Values {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            values
                .pairs()
                .filter(|(name, _)| *name != "csrf" && !name.starts_with('_')),
        )
        .finish();
    Values::from_body(encoded.as_bytes())
}

fn html_response(status: StatusCode, cx: &Cx, page: &Page, flash: Option<&str>) -> Response {
    let session = SessionIndicator::signed_in(cx.email.clone());
    let body = html! {
        div.page-head {
            div {
                h1 tabindex="-1" data-focus[page.focused] { (page.title) }
                @if !page.lead.is_empty() { p.lead { (page.lead) } }
            }
            @if !page.actions.is_empty() {
                div.page-actions { @for action in &page.actions { (action) } }
            }
        }
        (page.body)
    };
    let mut route = cx.route.clone();
    let section = page.section.split('?').next().unwrap_or_default();
    if let Some(selected) = route
        .navigation()
        .iter()
        .find(|candidate| route.href(candidate) == section)
    {
        route.page = selected;
    }
    let mut crumbs = shell::management_crumbs(&route);
    if !page.section.is_empty() {
        crumbs.push((String::new(), page.title.clone()));
    }

    let document = Document {
        title: &page.title,
        crumbs: &crumbs,
        sidebar: Some(shell::management_sidebar(&route, &cx.permissions)),
        body,
        state: &StateLine::timed(cx.started),
        session: &session,
        flash,
        csrf: Some(&cx.csrf),
    };
    let mut response = (status, document.render()).into_response();

    let headers = response.headers_mut();
    let uploads = page.connect_origins.join(" ");
    let wasm = if page.connect_origins.is_empty() && !page.wasm {
        ""
    } else {
        " 'wasm-unsafe-eval'"
    };
    let policy = format!(
        "default-src 'self'; script-src 'self'{wasm}; connect-src 'self' {uploads}; \
         object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    for (name, value) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "private, no-store"),
        (header::VARY, "Cookie"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    // Origins come from validated upload profiles; an unencodable one fails
    // closed to a policy without cross-origin connections.
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).unwrap_or_else(|_| {
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'")
        }),
    );
    response
}

fn append_cookie(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn decode(value: &str) -> String {
    let query = format!("v={value}");
    Values::from_query(&query).get("v").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_patterns_match_only_the_literal_name() {
        assert_eq!(literal_pattern("acme/a.b"), "acme\\/a\\.b");
    }

    #[test]
    fn control_fields_never_reach_an_action() {
        let values = without_control_fields(&Values::from_body(b"csrf=x&_intent=apply&name=a"));
        assert_eq!(values.pairs().collect::<Vec<_>>(), [("name", "a")]);
        assert!(values.submitted());
    }

    #[test]
    fn outcome_messages_survive_the_cookie_round_trip() {
        let message = "Renamed “A & B”; done.";
        assert_eq!(decode(&urlencode(message)), message);
    }
}
