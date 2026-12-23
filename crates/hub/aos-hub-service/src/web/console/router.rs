//! Authentication endpoints and server-rendered management pages.
//!
//! Management pages and guided actions are declared by [`aos_hub_ui`] and
//! rendered by [`manage`](super::manage), which calls the same service methods
//! as the Connect API. Native and Worker deployments mount this same router,
//! so neither runtime can grow a private management surface.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};

#[cfg(target_arch = "wasm32")]
use send_wrapper::SendWrapper;

use super::handlers;
use super::handlers::RequestStart;
use super::manifest::{ConsoleRouteMatched, declared_route, route_methods_for_path};
use super::ports::ConsoleDeps;
use crate::web::chrome::SessionIndicator;

#[cfg(not(target_arch = "wasm32"))]
type SharedState = ConsoleDeps;
#[cfg(target_arch = "wasm32")]
type SharedState = SendWrapper<ConsoleDeps>;

#[cfg(not(target_arch = "wasm32"))]
fn into_state(deps: ConsoleDeps) -> SharedState {
    deps
}

#[cfg(target_arch = "wasm32")]
fn into_state(deps: ConsoleDeps) -> SharedState {
    SendWrapper::new(deps)
}

#[cfg(not(target_arch = "wasm32"))]
fn from_state(state: SharedState) -> ConsoleDeps {
    state
}

#[cfg(target_arch = "wasm32")]
fn from_state(state: SharedState) -> ConsoleDeps {
    state.take()
}

#[cfg(not(target_arch = "wasm32"))]
fn send_bridge<F: std::future::Future>(future: F) -> F {
    future
}

#[cfg(target_arch = "wasm32")]
fn send_bridge<F: std::future::Future>(future: F) -> SendWrapper<F> {
    SendWrapper::new(future)
}

async fn method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

async fn enforce_declared_route(request: axum::extract::Request, next: Next) -> Response {
    let methods = route_methods_for_path(request.uri().path());
    let Some(methods) = methods else {
        return crate::web::status_pages::not_found(&SessionIndicator::anonymous(), None);
    };
    let allowed = (*request.method() == Method::GET && methods.allows_get())
        || (*request.method() == Method::POST && methods.allows_post());
    let mut response = if allowed {
        next.run(request).await
    } else {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static(methods.allow_header()),
        );
        response
    };
    response.extensions_mut().insert(ConsoleRouteMatched);
    response
}

struct DeclaredRouter(Router<SharedState>);

impl DeclaredRouter {
    fn new() -> Self {
        Self(Router::new())
    }

    fn route(self, path: &'static str, method_router: MethodRouter<SharedState>) -> Self {
        assert!(
            declared_route(path).is_some(),
            "console router path is absent from its manifest: {path}",
        );
        Self(self.0.route(path, method_router))
    }

    fn finish(self, deps: ConsoleDeps) -> Router {
        self.0
            .route_layer(axum::middleware::from_fn(enforce_declared_route))
            .with_state(into_state(deps))
    }
}

async fn management(
    state: SharedState,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Some(destination) = aos_hub_ui::registry_catalog_redirect(uri.path()) {
        return axum::response::Redirect::to(&destination).into_response();
    }
    super::manage::serve(from_state(state), method, uri, headers, body).await
}

fn management_get() -> MethodRouter<SharedState> {
    get(
        |State(state): State<SharedState>, headers: HeaderMap, uri: Uri| {
            send_bridge(management(state, Method::GET, headers, uri, Bytes::new()))
        },
    )
    .head(method_not_allowed)
}

fn management_action() -> MethodRouter<SharedState> {
    management_get().post(
        |State(state): State<SharedState>, headers: HeaderMap, uri: Uri, body: Bytes| {
            send_bridge(management(state, Method::POST, headers, uri, body))
        },
    )
}

/// Builds the shared authentication and browser-console router.
pub fn console_router(deps: ConsoleDeps) -> Router {
    DeclaredRouter::new()
        .route(
            "/oauth2/device_authorization",
            post(
                |State(state): State<SharedState>, headers, form: axum::extract::Form<_>| {
                    send_bridge(handlers::device_authorization(
                        from_state(state),
                        headers,
                        form,
                    ))
                },
            ),
        )
        .route(
            "/oauth2/token",
            post(
                |State(state): State<SharedState>, headers, form: axum::extract::Form<_>| {
                    send_bridge(handlers::oauth_token(from_state(state), headers, form))
                },
            ),
        )
        .route(
            "/oauth2/revoke",
            post(
                |State(state): State<SharedState>, headers, form: axum::extract::Form<_>| {
                    send_bridge(handlers::oauth_revoke(from_state(state), headers, form))
                },
            ),
        )
        .route(
            "/login",
            get(
                |State(state): State<SharedState>,
                 headers,
                 start: RequestStart,
                 query: Query<_>| {
                    send_bridge(handlers::login_form(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            )
            .post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::login_submit(
                    from_state(state),
                    headers,
                    start,
                    form,
                ))
            }),
        )
        .route(
            "/login/password",
            post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::login_password(
                    from_state(state),
                    headers,
                    start,
                    form,
                ))
            }),
        )
        .route(
            "/-/auth/session-token",
            post(|State(state): State<SharedState>, headers| {
                send_bridge(handlers::session_token(from_state(state), headers))
            }),
        )
        .route(
            "/auth/magic",
            get(
                |State(state): State<SharedState>,
                 headers,
                 start: RequestStart,
                 query: Query<_>| {
                    send_bridge(handlers::magic_review(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            )
            .post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::magic_consume(
                    from_state(state),
                    headers,
                    start,
                    form,
                ))
            }),
        )
        .route(
            "/auth/sso",
            post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::login_sso(from_state(state), headers, start, form))
            }),
        )
        .route(
            "/auth/oidc/start",
            get(
                |State(state): State<SharedState>,
                 headers,
                 start: RequestStart,
                 query: Query<_>| {
                    send_bridge(handlers::oidc_start(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            ),
        )
        .route(
            "/auth/oidc/callback",
            get(
                |State(state): State<SharedState>,
                 headers,
                 start: RequestStart,
                 query: Query<_>| {
                    send_bridge(handlers::oidc_callback(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            ),
        )
        .route(
            "/logout",
            get(
                |State(state): State<SharedState>, headers, start, query: Query<_>| {
                    send_bridge(handlers::logout_form(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            )
            .post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::logout(from_state(state), headers, form))
            }),
        )
        .route(
            "/-/account",
            get(
                |State(state): State<SharedState>, headers, start, query: Query<_>| {
                    send_bridge(handlers::account(from_state(state), headers, start, query))
                },
            ),
        )
        .route(
            "/-/account/password",
            post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::account_set_password(
                    from_state(state),
                    headers,
                    start,
                    form,
                ))
            }),
        )
        .route(
            "/-/reauth",
            get(
                |State(state): State<SharedState>,
                 headers,
                 start: RequestStart,
                 query: Query<_>| {
                    send_bridge(handlers::reauth_form(
                        from_state(state),
                        headers,
                        start,
                        query,
                    ))
                },
            )
            .post(|State(state): State<SharedState>, headers, start, form| {
                send_bridge(handlers::reauth(from_state(state), headers, start, form))
            }),
        )
        .route(
            "/-/account/sessions/revoke-all",
            post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::account_revoke_all_sessions(
                    from_state(state),
                    headers,
                    form,
                ))
            }),
        )
        .route(
            "/-/account/passkeys",
            get(
                |State(state): State<SharedState>, headers, start, query: Query<_>| {
                    send_bridge(handlers::passkeys(from_state(state), headers, start, query))
                },
            ),
        )
        .route(
            "/-/account/passkeys/rename",
            post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::passkeys_rename(from_state(state), headers, form))
            }),
        )
        .route(
            "/-/account/passkeys/remove",
            post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::passkeys_remove(from_state(state), headers, form))
            }),
        )
        .route(
            "/-/account/passkeys/begin",
            post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::passkeys_begin(from_state(state), headers, form))
            }),
        )
        .route(
            "/-/account/passkeys/finish",
            post(
                |State(state): State<SharedState>, headers, body: axum::Json<_>| {
                    send_bridge(handlers::passkeys_finish(from_state(state), headers, body))
                },
            ),
        )
        .route(
            "/auth/passkey/begin",
            post(|State(state): State<SharedState>, headers| {
                send_bridge(handlers::passkey_login_begin(from_state(state), headers))
            }),
        )
        .route(
            "/auth/passkey/finish",
            post(
                |State(state): State<SharedState>, headers, body: axum::Json<_>| {
                    send_bridge(handlers::passkey_login_finish(
                        from_state(state),
                        headers,
                        body,
                    ))
                },
            ),
        )
        .route(
            "/activate",
            get(|State(state): State<SharedState>, headers, start, query| {
                send_bridge(handlers::activate_form(
                    from_state(state),
                    headers,
                    start,
                    query,
                ))
            })
            .post(|State(state): State<SharedState>, headers, form| {
                send_bridge(handlers::activate_submit(from_state(state), headers, form))
            }),
        )
        .route("/-/instance", management_get())
        .route("/-/instance/{page}", management_get())
        .route("/-/instance/bindings/new", management_get())
        .route("/-/instance/domains/new", management_get())
        .route("/-/instance/network-policies/new", management_get())
        .route("/-/instance/endpoints/new", management_get())
        .route("/-/instance/gateways/new", management_get())
        .route("/-/caches", management_get())
        .route("/-/caches/{cache}", management_get())
        .route("/-/caches/{cache}/{page}", management_get())
        .route("/-/orgs", management_get())
        .route("/-/orgs/new", management_get())
        .route("/-/org/{org}", management_get())
        .route("/-/org/{org}/{page}", management_get())
        .route("/-/org/{org}/projects/new", management_get())
        .route("/-/org/{org}/registries/new", management_get())
        .route("/-/org/{org}/caches/new", management_get())
        .route("/-/org/{org}/bindings/new", management_get())
        .route("/-/org/{org}/domains/new", management_get())
        .route("/-/org/{org}/network-policies/new", management_get())
        .route("/-/org/{org}/endpoints/new", management_get())
        .route("/-/org/{org}/gateways/new", management_get())
        .route("/-/org/{org}/caches/{cache}", management_get())
        .route("/-/org/{org}/caches/{cache}/{page}", management_get())
        .route(
            "/-/org/{org}/invitations/accept",
            get(
                |State(state): State<SharedState>, headers, start, path, query| {
                    send_bridge(handlers::invitation_acceptance(
                        from_state(state),
                        headers,
                        start,
                        path,
                        query,
                    ))
                },
            )
            .post(
                |State(state): State<SharedState>, headers, start, path, form| {
                    send_bridge(handlers::accept_invitation(
                        from_state(state),
                        headers,
                        start,
                        path,
                        form,
                    ))
                },
            ),
        )
        .route("/{registry}/-/settings", management_get())
        .route("/{registry}/-/settings/{page}", management_get())
        .route("/-/instance/actions/{action}", management_action())
        .route("/-/orgs/actions/{action}", management_action())
        .route("/-/org/{org}/actions/{action}", management_action())
        .route("/-/caches/{cache}/actions/{action}", management_action())
        .route(
            "/-/org/{org}/caches/{cache}/actions/{action}",
            management_action(),
        )
        .route(
            "/{registry}/-/settings/actions/{action}",
            management_action(),
        )
        .finish(deps)
}
