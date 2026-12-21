//! Extra demo content that makes every management page worth opening.
//!
//! [`furnish`] also makes the demo account an instance owner. Its password is
//! public knowledge, so the caller must first establish, with
//! [`is_private_to_this_machine`], that nobody else can reach the server.

use std::net::SocketAddr;

use anyhow::{Context, Result};

use crate::db::Database;
use crate::domain::Role;

/// Returns whether a server is reachable only from the machine it runs on.
///
/// Both the socket and the advertised address must be loopback: a proxy could
/// expose a loopback socket, but then the external URL names the proxy.
#[must_use]
pub fn is_private_to_this_machine(listen_addr: SocketAddr, external_url: &str) -> bool {
    let advertised_locally = url::Url::parse(external_url).is_ok_and(|url| match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
    });
    listen_addr.ip().is_loopback() && advertised_locally
}

/// Adds demo content and instance access for the demo account.
///
/// # Errors
///
/// Returns an error when the demo account is missing or the database fails.
pub async fn furnish(db: &Database) -> Result<()> {
    let user = db
        .find_or_create_user(super::DEMO_EMAIL)
        .await
        .context("loading the demo account")?;
    db.grant_membership("user", user, "instance", Role::Owner.as_str())
        .await
        .context("granting the demo account instance access")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_servers_with_loopback_urls_are_private() {
        let local: SocketAddr = "127.0.0.1:8420".parse().unwrap();
        let open: SocketAddr = "0.0.0.0:8420".parse().unwrap();
        assert!(is_private_to_this_machine(local, "http://127.0.0.1:8420"));
        assert!(is_private_to_this_machine(local, "http://localhost:8420"));
        assert!(!is_private_to_this_machine(
            local,
            "https://hub.example.com"
        ));
        assert!(!is_private_to_this_machine(open, "http://127.0.0.1:8420"));
        assert!(!is_private_to_this_machine(local, "not a url"));
    }
}
