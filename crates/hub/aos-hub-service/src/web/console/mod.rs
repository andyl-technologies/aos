//! Shared authentication routes and server-rendered management pages.
//!
//! Native Hub and Cloudflare Worker deployments mount the same login/account
//! ceremonies and the same [`manage`] pages. Management does not have a second
//! authorization path: pages and guided actions call the same
//! [`RpcService`](crate::service::RpcService) methods as the Connect API and
//! the CLI, with a short-lived bearer minted from the browser session.
//!
//! The pre-auth `/login`, `/login/password`, `/auth/passkey/begin`, and
//! `/activate` paths are shared: they meter on the [`CLIENT_IP_HEADER`] each
//! shell stamps on ingress rather than on a native peer socket. The OIDC flow
//! (`/auth/sso`, `/auth/oidc/start`, `/auth/oidc/callback`) is shared too: its
//! token exchange and JWKS fetch go through the [`HttpClient`] port.

pub mod handlers;
pub mod manage;
pub mod manifest;
pub mod nested;
pub mod ports;
pub mod router;

pub use handlers::CLIENT_IP_HEADER;
pub(crate) use handlers::safe_return_path;
pub use manifest::{ConsoleRouteMatched, RouteMethods, RouteSpec, route_manifest};
pub use nested::dispatch_nested;
pub use ports::{ConsoleDeps, HttpClient};
pub use router::console_router;
