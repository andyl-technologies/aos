//! Pure stateless read-only edge reader semantics (`Terrane.Edge`).
//!
//! Serves six read-only routes directly from the object-store bucket:
//!
//! ```text
//! GET  /v1/store
//! GET  /v1/<domain>/packs/<id>.idx
//! POST /v1/<domain>/presign
//! GET  /v1/<domain>/packs/<id>                 -> 307 redirect to presigned bucket URL
//! GET  /v1/<domain>/catalog/_manifest          -> verified L1 manifest summary (or 421)
//! GET  /v1/<domain>/catalog/<ns>/<key>         -> zero-trust Hotcache lookup (or 421)
//! ```
//!
//! `POST /v1/<domain>/has`, `?all=1` multi-variant catalog reads, `catalogScan`,
//! `walHead`, all 6 write routes, and unknown routes return `421 notServed(home)`
//! before inspecting any token.

use terrane_authz::{Proof, ReplayCache, Token, WireScheme};
use terrane_catalog::{authorized_select, hotcache_authorized_select};
use terrane_format::domain::Domain;

use crate::errors::Outcome;
use crate::gateway::{
    GatewayBody, GatewayReader, GatewayRequest, GatewayResponse, GatewayState, GatewayStore,
    ReaderSigScheme, router_env, serve_catalog_manifest, serve_read, variant_to_row,
    verify_credentials,
};
use crate::route::Route;

/// Required `Cache-Control` header value enforced on every response for a
/// `private/*` domain route.
pub const PRIVATE_CACHE_CONTROL: &str = "private, no-store";

/// Returns whether the stateless edge worker serves `route` (`Terrane.Edge.served`).
///
/// Serves the 6 read-only routes (`Store`, `PackGet`, `Index`, `Presign`,
/// `CatalogManifest`, and single-winner `CatalogGet { all_variants: false }`).
/// Excludes `Has`, `CatalogGet { all_variants: true }`, `CatalogScan`, `WalHead`,
/// and all write routes.
#[must_use]
pub const fn is_served(route: &Route) -> bool {
    matches!(
        route,
        Route::Store
            | Route::PackGet(_, _)
            | Route::Index(_, _)
            | Route::Presign(_)
            | Route::CatalogManifest(_)
            | Route::CatalogGet {
                all_variants: false,
                ..
            }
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

#[allow(clippy::too_many_arguments)]
fn serve_hotcache_get<R: GatewayReader>(
    reader: &R,
    home: &[u8],
    shelves: &GatewayStore,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    domain: &Domain,
    ns: &[u8],
    key: &[u8],
) -> GatewayResponse {
    let Some(sel) = request.parsed_selector(reader) else {
        return GatewayResponse {
            outcome: Outcome::Invalid,
            body: GatewayBody::None,
        };
    };
    let shelf = shelves.shelf(domain);
    let cat = &shelf.catalog;
    if !cat.wals.is_empty() {
        return elsewhere(home);
    }
    let (Some(manifest), Some(snap)) = (&cat.manifest, &cat.snapshot) else {
        return elsewhere(home);
    };
    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| reader.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(reader);
    let env = router_env(reader, &sig_scheme, &auth_scheme, domain.clone(), now);
    let extra = cat.uncompacted_recalls(reader);

    let picked = match &cat.hotcache {
        Some((hc, shards)) => hotcache_authorized_select(
            &env,
            token,
            &proof.signature,
            manifest,
            hc,
            |node_id| {
                shards
                    .iter()
                    .find(|(id, _)| *id == node_id)
                    .map(|(_, recs)| recs.clone())
            },
            reader.budget(),
            &[],
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            &sel,
            ns,
            key,
            false,
            &extra,
        ),
        None => authorized_select(
            &env,
            token,
            &proof.signature,
            manifest,
            &cat.l1,
            reader.budget(),
            &[],
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            &sel,
            ns,
            key,
            false,
            &extra,
        ),
    };

    match picked {
        Some(v) => GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::CatalogRow(variant_to_row(key, &v)),
        },
        None => elsewhere(home),
    }
}

/// Pure stateless edge reader entry point (`Terrane.Edge.handle`).
///
/// Uses [`ReplayCache::empty`] (timestamp freshness without cross-request
/// memory), enforces active caller token revocation, preserves `400 invalid`
/// parity on invalid `Range` or `Terrane-Selector` headers, redirects valid
/// `PackGet` requests with `307`, and falls back to `421 notServed(home)` on
/// uncompacted WALs, stale/missing manifests, or hotcache misses.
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

    let state = GatewayState {
        store: store.clone(),
        replay: ReplayCache::empty(),
        backing: None,
    };
    let Some((token, proof)) = verify_credentials(reader, &state, now, request, &route) else {
        return GatewayResponse::absent();
    };

    let readable = token.readable_domains();
    let masked_store = store.masked(&readable);

    match &route {
        Route::PackGet(domain, pack) => {
            let gw = serve_read(
                reader,
                &readable,
                &masked_store,
                None,
                now,
                &token,
                &proof,
                request,
                &route,
            );
            if gw.outcome.is_success() {
                if let Some(found) = masked_store.shelf(domain).find_readable_pack(pack) {
                    let expires = now.saturating_add(reader.presign_lifetime_secs());
                    let location = reader.sign_found_pack(domain, *pack, &found, expires);
                    GatewayResponse {
                        outcome: Outcome::Redirect(location),
                        body: GatewayBody::None,
                    }
                } else {
                    GatewayResponse::absent()
                }
            } else if gw.outcome == Outcome::Invalid {
                GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                }
            } else {
                GatewayResponse::absent()
            }
        }
        Route::CatalogGet {
            domain,
            ns,
            key,
            all_variants: false,
        } => serve_hotcache_get(
            reader,
            home,
            &masked_store,
            now,
            &token,
            &proof,
            request,
            domain,
            ns,
            key,
        ),
        Route::CatalogGet {
            all_variants: true, ..
        } => elsewhere(home),
        Route::CatalogManifest(domain) => {
            if request.parsed_selector(reader).is_none() {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            }
            let gw = serve_catalog_manifest(reader, &masked_store, None, now, request, domain);
            if gw.outcome.is_success() {
                gw
            } else {
                elsewhere(home)
            }
        }
        other => serve_read(
            reader,
            &readable,
            &masked_store,
            None,
            now,
            &token,
            &proof,
            request,
            other,
        ),
    }
}
