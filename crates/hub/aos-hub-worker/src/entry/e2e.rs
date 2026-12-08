//! End-to-end Durable Object test endpoints on [`HubDb`] (`do-e2e` feature).

use worker::{Response, Result};

use aos_hub_db::db::TokenAuth;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_model::domain::{Permission, Principal, Role, Scope};

use super::durable_objects::HubDb;
use super::jobs::now_for_worker;
use super::HUB_JWT_SECRET;

impl HubDb {
    /// Publishes a complete inventory for the cache populated by the live driver.
    pub(super) async fn e2e_rescan_image_cache(&self) -> Result<Response> {
        let db = aos_hub_db::db::Database::attach(Box::new(
            crate::sqldobackend::SqlDoBackend::new(self.state.storage()),
        ));
        let cache = db
            .binary_cache_by_slug("flat-cache")
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("image cache inventory: {error:#}"))
            })?
            .ok_or_else(|| {
                worker::Error::RustError("image cache fixture is missing".to_string())
            })?;
        let provider =
            crate::e2e_surface::DoE2eSurfaceProvider::new(self.state.storage().sql()).map_err(
                |error| worker::Error::RustError(format!("image cache provider: {error:#}")),
            )?;
        let stats = aos_hub_service::cache_scan::rescan_cache(&db, &provider, &cache)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("image cache rescan: {error:#}"))
            })?;
        Response::ok(format!(
            "added={} removed={} unchanged={}",
            stats.added, stats.removed, stats.unchanged
        ))
    }

    /// Installs the disposable topology and returns an authenticated token.
    ///
    /// # Errors
    ///
    /// Returns a `worker` error when the live SQL transaction, topology
    /// fixture, principal grant, token mint, or response encoding fails.
    pub(super) async fn e2e_managed_registry_bootstrap(
        &self,
        producer_surface: &[u8],
    ) -> Result<Response> {
        use aos_hub_db::db::Database;
        let backend = crate::sqldobackend::SqlDoBackend::new(self.state.storage());
        backend
            .e2e_assert_checked_batch_row_counts_and_rollback()
            .await
            .map_err(|error| worker::Error::RustError(format!("checked batch: {error:#}")))?;
        let db = Database::attach(Box::new(backend));
        db.install_do_e2e_topology_fixture()
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("topology fixture: {error:#}"))
            })?;
        // The signed system-image fixture advertises this cache to
        // anonymous clients. Keep the topology fixture's write authority,
        // but qualify the public read policy before its route snapshot is
        // created below.
        let image_cache = db
            .binary_cache_by_slug("flat-cache")
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("image cache fixture: {error:#}"))
            })?
            .ok_or_else(|| {
                worker::Error::RustError("image cache fixture is missing".to_string())
            })?;
        db.update_binary_cache(
            image_cache.id,
            &image_cache.name,
            "public",
            image_cache.priority,
            &image_cache.compression,
            image_cache.want_mass_query,
        )
        .await
        .map_err(|error| {
            worker::Error::RustError(format!("public image cache fixture: {error:#}"))
        })?;
        for (surface, placement_id, slug) in [
            (
                aos_hub_db::db::SurfaceTarget::BinaryCache(2),
                3,
                "flat-cache",
            ),
            (
                aos_hub_db::db::SurfaceTarget::BinaryCache(1),
                1,
                "failure/cache",
            ),
            (
                aos_hub_db::db::SurfaceTarget::Registry(2),
                4,
                "flat-registry",
            ),
            (
                aos_hub_db::db::SurfaceTarget::Registry(1),
                2,
                "failure/registry",
            ),
        ] {
            crate::e2e_surface::configure_hub_route(&db, surface, placement_id, slug)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("fixture route: {error:#}"))
                })?;
        }
        for (registry_id, placement_id, port, access_policy_kind) in
            [(2, 4, 8799, "public"), (1, 2, 8800, "hub_auth")]
        {
            crate::e2e_surface::configure_oci_route(
                &db,
                registry_id,
                placement_id,
                port,
                access_policy_kind,
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("fixture OCI route: {error:#}"))
            })?;
        }
        let image_fixture = crate::e2e_surface::decode_producer_surface_fixture(
            producer_surface,
        )
        .map_err(|error| worker::Error::RustError(format!("producer fixture: {error:#}")))?;
        let _image_fixture =
            crate::e2e_surface::DoE2eSurfaceProvider::new(self.state.storage().sql())
                .map_err(|error| worker::Error::RustError(format!("image surface: {error:#}")))?
                .install_signed_image_fixtures(&db, image_fixture)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("image fixture: {error:#}"))
                })?;
        let public_registry = db
            .registry_by_slug("failure/images-public")
            .await
            .map_err(|error| worker::Error::RustError(format!("image registry: {error:#}")))?
            .ok_or_else(|| worker::Error::RustError("public image registry missing".into()))?;
        let gc_root_count = db
            .list_system_image_root_keys(public_registry.id)
            .await
            .map_err(|error| worker::Error::RustError(format!("image GC roots: {error:#}")))?
            .len();
        if gc_root_count != 0 {
            return Err(worker::Error::RustError(format!(
                "store-backed apr image publication produced {gc_root_count} direct-object GC roots"
            )));
        }
        // Materialize topology setup events before installing the webhook.
        // The lifecycle assertion below must observe only its two seeded
        // events, and a newly-created hook must not receive historical
        // placement or image-publication notifications.
        loop {
            let materialized = db.materialize_topology_events().await.map_err(|error| {
                worker::Error::RustError(format!(
                    "fixture event pre-materialization: {error:#}"
                ))
            })?;
            if materialized == 0 {
                break;
            }
        }
        let webhook_id = db
            .seed_webhook_for_test(
                1,
                "https://hooks.example.test/aos",
                "worker://e2e/webhook/v1",
                "0000000000000000000000000000000000000000000000000000000000000000",
                &[],
            )
            .await
            .map_err(|error| worker::Error::RustError(format!("webhook fixture: {error:#}")))?;
        for event_name in ["webhook.created", "webhook.deleted"] {
            db.seed_topology_event_for_test(
                event_name,
                "org:00000000000000000000000000000001",
                "webhook",
                &format!("webhook:{webhook_id}"),
            )
            .await
            .map_err(|error| worker::Error::RustError(format!("webhook outbox: {error:#}")))?;
        }
        let materialized = db.materialize_topology_events().await.map_err(|error| {
            worker::Error::RustError(format!("webhook materialization: {error:#}"))
        })?;
        if materialized != 2
            || db
                .claim_due_deliveries(now_for_worker().saturating_add(60), 10, 30)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("webhook claims: {error:#}"))
                })?
                .len()
                != 2
            || !db
                .seed_delete_webhook_for_test(webhook_id)
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!("webhook delete: {error:#}"))
                })?
        {
            return Err(worker::Error::RustError(
                "Worker DO webhook lifecycle assertion failed".into(),
            ));
        }
        let user_id = db
            .create_user("workerd@example.test", None)
            .await
            .map_err(|error| worker::Error::RustError(format!("e2e user: {error:#}")))?;
        db.grant_membership("user", user_id, "instance", Role::Owner.as_str())
            .await
            .map_err(|error| worker::Error::RustError(format!("e2e grant: {error:#}")))?;
        let (docker_username, docker_password) = db
            .create_token(
                Principal::user(user_id),
                "instance",
                &[Permission::Read, Permission::Publish],
                Some("workerd OCI parity Docker credential"),
                None,
            )
            .await
            .map_err(|error| {
                worker::Error::RustError(format!("e2e Docker credential: {error:#}"))
            })?;
        let session = db
            .create_session(user_id, 3_600, 0)
            .await
            .map_err(|error| worker::Error::RustError(format!("e2e session: {error:#}")))?;
        let session_auth = db
            .validate_session(&session)
            .await
            .map_err(|_| worker::Error::RustError("e2e session validation failed".into()))?
            .ok_or_else(|| worker::Error::RustError("e2e session validation failed".into()))?;
        let jwt = JwtKeys::from_secret(self.env.secret(HUB_JWT_SECRET)?.to_string().as_bytes());
        let token = jwt
            .mint_browser_session(
                &TokenAuth {
                    token_id: format!("browser-session-{user_id}"),
                    owner: Principal::user(user_id),
                    owner_incarnation: Some(session_auth.owner_incarnation),
                    browser_session_id_hash: Some(session_auth.session_id_hash),
                    scope: Scope::root(),
                    permissions: vec![
                        Permission::IamAdmin,
                        Permission::RegistryConfigure,
                        Permission::Publish,
                        Permission::Read,
                    ],
                    expires_at: None,
                },
                3_600,
            )
            .map_err(|error| worker::Error::RustError(format!("e2e token: {error:#}")))?;
        Response::from_json(&serde_json::json!({
            "token": token,
            "session": session,
            "gc_root_count": gc_root_count,
            "docker_username": docker_username,
            "docker_password": docker_password,
            "oci_public_base": "http://127.0.0.1:8799",
            "oci_public_registry": "flat-registry",
            "oci_private_base": "http://127.0.0.1:8800",
            "oci_private_registry": "failure/registry",
        }))
    }
}
