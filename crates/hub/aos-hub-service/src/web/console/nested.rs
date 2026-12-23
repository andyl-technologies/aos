//! Canonical registry-console dispatch for flat and nested registry paths.
//!
//! Axum parameters capture one segment, while registry identities may contain
//! several. Both deployment runtimes therefore offer requests containing
//! `/-/settings` to this shared dispatcher before consumer browse routing. It
//! serves the same management pages and guided actions as the flat router for
//! every exact route in [`aos_hub_ui`] and leaves all other paths untouched.

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::console::manifest::ConsoleRouteMatched;
use crate::web::console::ports::ConsoleDeps;

/// Dispatches an exact registry management page or guided action.
///
/// # Returns
///
/// Returns `None` for non-registry or unknown paths. A canonical path returns
/// its page or action, and `405 Method Not Allowed` for undeclared methods.
pub async fn dispatch_nested(
    deps: ConsoleDeps,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Option<Response> {
    let path = uri.path();
    if !path.contains("/-/settings") {
        return None;
    }
    if let Some(destination) = aos_hub_ui::registry_catalog_redirect(path) {
        let mut response = if method == Method::GET {
            Redirect::to(&destination).into_response()
        } else {
            let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            response
        };
        response.extensions_mut().insert(ConsoleRouteMatched);
        return Some(response);
    }
    let methods = super::manifest::route_methods_for_path(path)?;
    let (route, _) = aos_hub_ui::ConsoleRoute::resolve_action(path)
        .or_else(|| aos_hub_ui::ConsoleRoute::resolve(path).map(|route| (route, String::new())))?;
    if !matches!(route.scope, aos_hub_ui::ConsoleScope::Registry { .. }) {
        return None;
    }

    let allowed = (method == Method::GET && methods.allows_get())
        || (method == Method::POST && methods.allows_post());
    let mut response = if allowed {
        super::manage::serve(deps, method, uri, headers, body).await
    } else {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static(methods.allow_header()),
        );
        response
    };
    response.extensions_mut().insert(ConsoleRouteMatched);
    Some(response)
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_contract_rejects_removed_registry_aliases() {
        assert!(aos_hub_ui::ConsoleRoute::resolve("/andyl/main/-/settings/signing-key").is_none());
        assert!(aos_hub_ui::ConsoleRoute::resolve("/andyl/main/-/settings/signing-keys").is_some());
    }
}
