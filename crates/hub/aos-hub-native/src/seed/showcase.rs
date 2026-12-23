//! Extra demo content that makes every management page worth opening.
//!
//! [`furnish`] also makes the demo account an instance owner. Its password is
//! public knowledge, so the caller must first establish, with
//! [`is_private_to_this_machine`], that nobody else can reach the server.

use std::net::SocketAddr;

use anyhow::{Context, Result};
use sha2::{Digest as _, Sha256};

use crate::db::{Database, NewSurfacePlacementSpec, OrgQuota, SurfaceTarget};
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
/// Nobody can sign in as the invented colleagues: they have no password, and
/// the invitation's secret is discarded.
///
/// # Errors
///
/// Returns an error when the demo organization is missing or the database
/// fails.
pub async fn furnish(db: &Database) -> Result<()> {
    let user = db
        .find_or_create_user(super::DEMO_EMAIL)
        .await
        .context("loading the demo account")?;
    db.grant_membership("user", user, "instance", Role::Owner.as_str())
        .await
        .context("granting the demo account instance access")?;

    let org = db
        .org_by_slug(super::DEMO_ORG)
        .await?
        .context("the demo organization is missing")?;
    add_people(db, org.id, &org.stable_id)
        .await
        .context("adding demo people")?;
    add_resources(db, org.id, &org.stable_id)
        .await
        .context("adding demo resources")?;

    let second = db
        .create_org_with_owner("acme", "Acme Robotics", user)
        .await?;
    db.create_project(second, "", "Acme Robotics root").await?;
    Ok(())
}

async fn add_people(db: &Database, org: i64, scope: &str) -> Result<()> {
    for (email, name, role) in [
        ("ada@example.com", "Ada Moreno", Role::Admin),
        ("lin@example.com", "Lin Okafor", Role::Maintainer),
        ("sam@example.com", "Sam Whitfield", Role::Viewer),
    ] {
        let person = db.create_user(email, Some(name)).await?;
        db.grant_membership("user", person, scope, role.as_str())
            .await?;
    }

    let robot = db.create_service_account(org, "release-bot").await?;
    db.grant_membership("service_account", robot, scope, Role::Maintainer.as_str())
        .await?;

    let unusable_token = hex::encode(Sha256::digest(uuid::Uuid::new_v4().as_bytes()));
    let next_week = aos_hub_model::clock::now_unix_secs() + 7 * 24 * 60 * 60;
    db.create_invitation(
        org,
        "jo@example.com",
        scope,
        Role::Viewer.as_str(),
        &unusable_token,
        next_week,
    )
    .await?;
    Ok(())
}

async fn add_resources(db: &Database, org: i64, scope: &str) -> Result<()> {
    db.create_project(org, "platform", "Platform").await?;
    db.create_delivery_domain(
        scope,
        Some(org),
        "packages.example.com",
        "seed-delivery-domain",
    )
    .await?;
    db.set_org_quota(
        org,
        &OrgQuota {
            max_bytes: Some(50 * 1024 * 1024 * 1024),
            max_objects: Some(100_000),
            max_registries: Some(10),
            max_tokens: Some(25),
        },
    )
    .await?;

    let cache = db
        .create_binary_cache(
            Some(org),
            "demo/builds",
            "CI builds",
            "private",
            40,
            "zstd",
            true,
        )
        .await?;
    let cache = db
        .binary_cache_by_id(cache)
        .await?
        .context("the demo cache disappeared")?;
    // The registries' seeding already let this organization use the binding.
    let binding = db
        .instance_default_binding()
        .await?
        .context("the default storage binding is missing")?;
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache.id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "caches/builds".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await?;
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await?;

    // Uploads and drafts need a main copy, which a real Hub gets from setup.
    let mut surfaces = vec![SurfaceTarget::BinaryCache(cache.id)];
    for name in [super::DEMO_REGISTRY, super::DEMO_PRIVATE_REGISTRY] {
        let slug = format!("{}/{name}", super::DEMO_ORG);
        let registry = db
            .registry_by_slug(&slug)
            .await?
            .with_context(|| format!("the demo registry {slug} is missing"))?;
        surfaces.push(SurfaceTarget::Registry(registry.id));
    }
    for surface in surfaces {
        accept_writes(db, surface).await?;
    }
    Ok(())
}

/// Makes the only copy of a registry or cache its main copy.
async fn accept_writes(db: &Database, surface: SurfaceTarget) -> Result<()> {
    let placement = db
        .list_surface_placements(surface)
        .await?
        .into_iter()
        .next()
        .context("the demo content has no storage location")?;
    let revision = db
        .binding_write_state(placement.binding_id)
        .await?
        .and_then(|state| state.current_write_revision)
        .context("the default storage binding does not accept writes")?;

    db.bind_surface_placement_write_capability(placement.id, revision)
        .await?;
    db.create_surface_write_authority(
        surface,
        &format!("seed-write-authority-{}", placement.id),
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await?;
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
