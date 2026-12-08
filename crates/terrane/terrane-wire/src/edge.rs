//! Pure read-only edge reader semantics (`Terrane.Edge`).
//!
//! Serves five read-only routes directly from the object-store bucket:
//!
//! ```text
//! GET  /v1/store
//! GET  /v1/<domain>/refs/<name>
//! GET  /v1/<domain>/packs/<id>.idx
//! POST /v1/<domain>/presign
//! GET  /v1/<domain>/packs/<id>       -> 307 redirect to presigned bucket URL
//! ```
//!
//! `POST /v1/<domain>/has`, all writes, ref listings, logs, and unknown routes
//! return `421 notServed(home)` before inspecting any token.

use terrane_authz::ReplayCache;
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;

use crate::errors::Outcome;
use crate::gateway::{
    GatewayBody, GatewayReader, GatewayRequest, GatewayResponse, GatewayStore,
    PRESIGN_LIFETIME_SECS, serve_read, verify_credentials,
};
use crate::route::Route;

/// Required `Cache-Control` header value enforced on every response for a
/// `private/*` domain route.
pub const PRIVATE_CACHE_CONTROL: &str = "private, no-store";

/// Returns whether the stateless edge worker serves `route` (`Terrane.Edge.served`).
///
/// Explicitly excludes `Route::Has` because raw bucket storage has no global
/// object-to-pack index; callers are directed to the home gateway with `421`.
#[must_use]
pub const fn is_served(route: &Route) -> bool {
    matches!(
        route,
        Route::Store
            | Route::RefGet(_, _)
            | Route::Index(_, _)
            | Route::Presign(_)
            | Route::PackGet(_, _)
    )
}

/// Returns the `Cache-Control` header required for `route`.
///
/// Any route addressing a [`Domain::Private`] domain MUST carry
/// `Cache-Control: private, no-store` so shared CDN caches never retain private
/// metadata, redirects, or error responses.
#[must_use]
pub const fn cache_control_header(route: &Route) -> Option<&'static str> {
    match route.domain() {
        Some(Domain::Private(_)) => Some(PRIVATE_CACHE_CONTROL),
        Some(Domain::Public) | None => None,
    }
}

/// Returns the `421 notServed(home)` response (`Terrane.Edge.elsewhere`).
#[must_use]
pub fn elsewhere(home: &[u8]) -> GatewayResponse {
    GatewayResponse {
        outcome: Outcome::NotServed(home.to_vec()),
        body: GatewayBody::None,
    }
}

/// Pure stateless edge reader entry point (`Terrane.Edge.handle`).
///
/// Uses [`ReplayCache::empty`] (timestamp freshness without cross-request
/// memory), returns `307` redirecting to a presigned bucket URL valid for
/// [`PRESIGN_LIFETIME_SECS`] on `GET /v1/<domain>/packs/<id>`, and delegates
/// all other served routes to [`serve_read`].
#[must_use]
pub fn handle<R: GatewayReader>(
    reader: &R,
    home: &[u8],
    store: &GatewayStore,
    now: u64,
    request: &GatewayRequest,
) -> GatewayResponse {
    let Some(route) = Route::parse(request.method, &request.path, &request.query) else {
        return elsewhere(home);
    };

    if !is_served(&route) {
        return elsewhere(home);
    }

    if route == Route::Store {
        return GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::Info(reader.store_info().to_vec()),
        };
    }

    let empty_replay = ReplayCache::empty();
    let Some((token, _proof)) =
        verify_credentials(reader, store, &empty_replay, now, request, &route)
    else {
        return GatewayResponse::absent();
    };

    let readable = token.readable_domains();
    let masked_store = store.masked(&readable);

    match &route {
        Route::PackGet(domain, pack) => {
            let check = serve_read(
                reader,
                &readable,
                &masked_store,
                now,
                &token,
                request,
                &route,
            );
            if check.outcome.is_success() {
                let nonce = masked_store.shelf(domain).nonce_of(pack);
                let expires = now.saturating_add(PRESIGN_LIFETIME_SECS);
                let location = reader.sign_url(
                    &StoreKey::Pack {
                        domain: domain.clone(),
                        id: *pack,
                        nonce,
                    },
                    expires,
                );
                GatewayResponse {
                    outcome: Outcome::Redirect(location),
                    body: GatewayBody::None,
                }
            } else {
                GatewayResponse::absent()
            }
        }
        other => serve_read(
            reader,
            &readable,
            &masked_store,
            now,
            &token,
            request,
            other,
        ),
    }
}
