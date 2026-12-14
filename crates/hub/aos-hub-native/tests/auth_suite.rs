//! Grouped integration test suite: `auth_suite`.

mod common;
mod support;

#[path = "auth_suite/auth.rs"]
mod auth;
#[path = "auth_suite/oidc.rs"]
mod oidc;
#[path = "auth_suite/password.rs"]
mod password;
#[path = "auth_suite/webauthn.rs"]
mod webauthn;
