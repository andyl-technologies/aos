//! Unit tests for campaign repository-store deployment parsing.

// crucible-lint: allow panic-shortcut -- unit fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use crucible_store::content_store::{
    BlobHandle, ImmutableBlobBackend, MutableRefBackend, RefName, StoreNodeKind,
};
use tempfile::TempDir;

use super::*;

#[test]
fn strict_composed_store_loads_and_reauthenticates_encryption_on_restart() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment("");

    let loaded = load_campaign_repository_graph(&deployment).expect("load composed campaign store");
    let graph = loaded.graph.clone();
    let bytes = b"initialize encrypted campaign storage";
    let id = ContentId::for_bytes(ObjectKind::Trace, 1, bytes);
    let LoadedRefBackend::Directory(refs) = &loaded.refs else {
        panic!("local fixture must use directory refs");
    };
    let publication = refs
        .acquire_publication_guard()
        .expect("acquire fixture ref publication guard");
    graph
        .put_if_absent(id, &BlobHandle::from_bytes(bytes.to_vec()))
        .expect("initialize encrypted campaign storage");
    refs.compare_exchange(
        &RefName::new("campaigns/refresh").expect("fixture ref name"),
        None,
        id,
    )
    .expect("publish authenticated fixture ref");
    drop(publication);
    drop(loaded);
    drop(graph);
    let authenticated = authenticate_campaign_store_capabilities(&deployment)
        .expect("authenticate refreshed store capabilities");
    assert_eq!(authenticated.physical_placements, 1);
    assert_eq!(authenticated.references, 1);
    assert_eq!(authenticated.reference_generation.len(), 64);
    assert_eq!(
        authenticated.capabilities,
        vec![
            "encryption-key:campaign-key",
            "namespace:campaign/local",
            "object-profile:crucible.campaign.object-profile.v1",
            "refs:directory",
        ]
    );

    fs::write(&fixture.key, [0x52; 32]).expect("replace key generation");
    let Err(error) = authenticate_campaign_store_capabilities(&deployment) else {
        panic!("changed key authenticated during credential refresh");
    };
    assert!(
        error
            .to_string()
            .contains("physical store authentication failed")
    );
}

#[test]
fn strict_sqlite_store_loads_and_reopens_with_physical_admin() {
    let fixture = StoreDeploymentFixture::new();
    let sqlite_root = fixture.root.join("sqlite-objects");
    fs::create_dir(&sqlite_root).expect("secure SQLite root");
    fs::set_permissions(&sqlite_root, fs::Permissions::from_mode(0o700))
        .expect("secure SQLite root mode");
    let deployment = fixture.root.join("sqlite-store.toml");
    fs::write(
        &deployment,
        format!(
            r#"schema = "crucible.campaign-repository-store"
version = 2
root = "sqlite"
admitted_kinds = {}
ref_directory = {:?}

[[nodes]]
id = "sqlite"
[nodes.spec]
kind = "sqlite"
root = {:?}
"#,
            all_object_kinds_toml(),
            fixture.refs,
            sqlite_root,
        ),
    )
    .expect("authored SQLite deployment");
    fs::set_permissions(&deployment, fs::Permissions::from_mode(0o600))
        .expect("secure deployment mode");

    let loaded = load_campaign_repository_graph(&deployment).expect("strict SQLite graph");
    assert_eq!(loaded.graph.describe()[0].kind, StoreNodeKind::Sqlite);
    assert_eq!(loaded.maintenance.physical().len(), 1);
    let bytes = b"authored SQLite campaign object";
    let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    loaded
        .graph
        .put_if_absent(id, &BlobHandle::from_bytes(bytes))
        .expect("durable authored store put");
    drop(loaded);

    let reopened = load_campaign_repository_graph(&deployment).expect("reopened SQLite graph");
    assert!(
        reopened
            .graph
            .contains(id)
            .expect("cold authenticated object")
    );
    reopened
        .into_store()
        .expect("maintained SQLite repository store");
}

#[test]
fn physical_verification_preserves_public_aggregate_bounds() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment("");
    let loaded =
        load_campaign_repository_graph(&deployment).expect("load bounded verification graph");
    let first_bytes = b"first physical placement";
    let first_id = ContentId::for_bytes(ObjectKind::Trace, 1, first_bytes);
    loaded
        .graph
        .put_if_absent(first_id, &BlobHandle::from_bytes(first_bytes.to_vec()))
        .expect("publish first physical placement");

    let Err(error) = verify_loaded_campaign_store_inventory(
        loaded,
        StoreGraphVerificationLimits::new(0, MAX_STORE_VERIFY_LOGICAL_BYTES)
            .expect("test verification bounds are valid"),
    ) else {
        panic!("placement-count bound must fail during the first inventory");
    };
    assert!(error.to_string().contains("fixed verification bound"));

    let loaded = load_campaign_repository_graph(&deployment).expect("reload byte-bound graph");
    let Err(error) = verify_loaded_campaign_store_inventory(
        loaded,
        StoreGraphVerificationLimits::new(1, first_bytes.len() as u64 - 1)
            .expect("test verification bounds are valid"),
    ) else {
        panic!("logical-byte bound must fail during the first inventory");
    };
    assert!(error.to_string().contains("fixed verification bound"));
}

#[test]
fn strict_composed_store_rejects_unknown_fields_before_backend_effects() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment("unknown_field = true\n");

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("unknown deployment field was accepted");
    };
    assert!(error.to_string().contains("unknown field"));
    assert!(
        fs::read_dir(&fixture.objects)
            .expect("objects directory")
            .next()
            .is_none()
    );
    assert!(
        fs::read_dir(&fixture.refs)
            .expect("refs directory")
            .next()
            .is_none()
    );
}

#[test]
fn strict_composed_store_requires_the_complete_campaign_kind_profile() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment_with_kinds("[\"campaign-fact\"]", "");

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("partial campaign kind profile was accepted");
    };
    assert!(error.to_string().contains("do not exactly cover"));
}

#[test]
fn strict_composed_store_rejects_extraneous_keys_before_reading_them() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment(
        r#"[[keys]]
id = "unused-key"
path = "/definitely/missing/campaign-store-key.bin"
"#,
    );

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("extraneous encryption-key capability was accepted");
    };
    assert!(
        error
            .to_string()
            .contains("do not exactly match encrypted graph leaves")
    );
}

#[test]
fn strict_s3_store_binds_remote_graph_refs_and_maintenance_without_network_io() {
    let fixture = StoreDeploymentFixture::new();
    let credentials = fixture.write_s3_credentials(None);
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-primary",
        "campaign/s3-primary",
        &credentials,
        "https://s3.example.invalid",
    );

    let loaded = load_campaign_repository_graph(&deployment).expect("load strict S3 deployment");
    assert!(
        loaded
            .graph
            .describe()
            .iter()
            .any(|node| { node.kind == StoreNodeKind::S3 && node.capabilities.durable })
    );
    assert_eq!(loaded.maintenance.physical().len(), 1);
    assert_eq!(loaded.maintenance.s3_multipart_cleanup().len(), 1);
    assert!(matches!(&loaded.refs, LoadedRefBackend::S3(_)));
    loaded.into_store().expect("bind maintained S3 store");
}

#[test]
fn strict_s3_store_rejects_expired_credentials_before_worker_start() {
    let fixture = StoreDeploymentFixture::new();
    let credentials = fixture.write_s3_credentials(Some(1));
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-expired",
        "campaign/s3-expired",
        &credentials,
        "https://s3.example.invalid",
    );

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("expired S3 credentials were accepted");
    };
    assert!(error.to_string().contains("credential is expired"));
}

#[test]
fn strict_s3_store_never_reflects_malformed_secret_material() {
    let fixture = StoreDeploymentFixture::new();
    let credentials = fixture.root.join("malformed-s3-credentials.toml");
    let secret = "must-not-appear-in-diagnostics";
    fs::write(
        &credentials,
        format!(
            r#"schema = "crucible.campaign-s3-credentials"
version = 1
access_key_id = "CAMPAIGNACCESSKEY"
secret_access_key = "{secret}"
unknown_secret_field = true
"#,
        ),
    )
    .expect("write malformed S3 credentials");
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600))
        .expect("secure malformed S3 credentials");
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-redaction",
        "campaign/s3-redaction",
        &credentials,
        "https://s3.example.invalid",
    );

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("malformed S3 credentials were accepted");
    };
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("invalid S3 credential body"));
    assert!(!diagnostic.contains(secret));
}

#[test]
fn strict_s3_store_rejects_endpoint_mismatch_before_credential_io() {
    let fixture = StoreDeploymentFixture::new();
    let missing = fixture.root.join("missing-credentials.toml");
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-required",
        "campaign/s3-unused",
        &missing,
        "https://s3.example.invalid",
    );

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("mismatched S3 endpoint capability was accepted");
    };
    assert!(
        error
            .to_string()
            .contains("do not exactly match graph and ref requirements")
    );
}

#[test]
fn strict_s3_store_rejects_non_https_endpoint_before_credential_io() {
    let fixture = StoreDeploymentFixture::new();
    let missing = fixture.root.join("missing-credentials.toml");
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-insecure",
        "campaign/s3-insecure",
        &missing,
        "http://s3.example.invalid",
    );

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("plaintext S3 endpoint was accepted");
    };
    assert!(error.to_string().contains("bounded HTTPS origin"));
}

#[test]
fn strict_s3_store_requires_explicit_strong_cas_attestation_before_credential_io() {
    let fixture = StoreDeploymentFixture::new();
    let missing = fixture.root.join("missing-credentials.toml");
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-unattested",
        "campaign/s3-unattested",
        &missing,
        "https://s3.example.invalid",
    );
    let body = fs::read_to_string(&deployment).expect("read S3 deployment");
    fs::write(
        &deployment,
        body.replace(
            "strong_cas_conformance = true",
            "strong_cas_conformance = false",
        ),
    )
    .expect("remove S3 strong-CAS attestation");

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("unattested S3 service was accepted");
    };
    assert!(
        error
            .to_string()
            .contains("strong-CAS conformance attestation")
    );
}

#[test]
fn strict_s3_store_rejects_overlapping_graph_and_ref_namespaces_before_credential_io() {
    let fixture = StoreDeploymentFixture::new();
    let missing = fixture.root.join("missing-credentials.toml");
    let deployment = fixture.write_s3_deployment(
        "campaign/s3-overlap",
        "campaign/s3-overlap",
        &missing,
        "https://s3.example.invalid",
    );
    let body = fs::read_to_string(&deployment).expect("read S3 deployment");
    fs::write(
        &deployment,
        body.replace(
            "prefix = \"campaign/refs\"",
            "prefix = \"campaign/objects\"",
        ),
    )
    .expect("overlap S3 namespaces");

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("overlapping S3 physical namespaces were accepted");
    };
    assert!(error.to_string().contains("physical namespaces overlap"));
}

#[test]
fn strict_composed_store_rejects_insecure_deployment_permissions() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment("");
    fs::set_permissions(&deployment, fs::Permissions::from_mode(0o640))
        .expect("weaken deployment mode");

    let Err(error) = load_campaign_repository_store(&deployment) else {
        panic!("insecure deployment mode was accepted");
    };
    assert!(error.to_string().contains("mode-0600"));
}

#[test]
fn serve_selects_the_composed_store_without_creating_default_leafs() {
    let fixture = StoreDeploymentFixture::new();
    let deployment = fixture.write_deployment("");
    let state = fixture.root.join("state");
    fs::create_dir(&state).expect("campaign state directory");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("secure campaign state");
    let metadata = fs::metadata(&fixture.root).expect("fixture metadata");
    let policy = fixture.root.join("policy.toml");
    fs::write(
        &policy,
        format!(
            r#"schema = "crucible.campaign-local-policy"
version = 1

[[bindings]]
user_id = {}
group_id = {}
principal = "operator"

[[grants]]
principal = "operator"
operation = "get-campaign"
campaign = "*"
"#,
            metadata.uid(),
            metadata.gid()
        ),
    )
    .expect("campaign policy");
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600))
        .expect("secure campaign policy");
    let socket = fixture.root.join("campaign.sock");
    let cli = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trusted-unauthenticated-bind",
        "--campaign-socket",
        socket.to_str().expect("socket path"),
        "--campaign-state",
        state.to_str().expect("state path"),
        "--campaign-policy",
        policy.to_str().expect("policy path"),
        "--campaign-store",
        deployment.to_str().expect("deployment path"),
    ]);
    let Commands::Serve(args) = &cli.command else {
        panic!("expected serve command");
    };
    validate_serve_invocation(args).expect("valid composed-store serve profile");
    let service = open_local_campaign_service(args, None, None, None)
        .expect("open composed-store service")
        .expect("configured campaign service");
    assert!(!state.join("objects").exists());
    assert!(!state.join("refs").exists());
    drop(service);
}

struct StoreDeploymentFixture {
    _directory: TempDir,
    root: PathBuf,
    objects: PathBuf,
    refs: PathBuf,
    key: PathBuf,
}

impl StoreDeploymentFixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("campaign store fixture");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("secure fixture root");
        let objects = directory.path().join("objects");
        let refs = directory.path().join("refs");
        fs::create_dir(&objects).expect("objects directory");
        fs::create_dir(&refs).expect("refs directory");
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o700))
            .expect("secure objects directory");
        fs::set_permissions(&refs, fs::Permissions::from_mode(0o700))
            .expect("secure refs directory");
        let key = directory.path().join("key.bin");
        fs::write(&key, [0x31; 32]).expect("encryption key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))
            .expect("secure encryption key");
        Self {
            root: directory.path().to_owned(),
            _directory: directory,
            objects,
            refs,
            key,
        }
    }

    fn write_deployment(&self, extra: &str) -> PathBuf {
        self.write_deployment_with_kinds(&all_object_kinds_toml(), extra)
    }

    fn write_deployment_with_kinds(&self, kinds: &str, extra: &str) -> PathBuf {
        let deployment = self.root.join("store.toml");
        fs::write(
            &deployment,
            format!(
                r#"schema = "crucible.campaign-repository-store"
version = 2
root = "profile"
admitted_kinds = {kinds}
ref_directory = {refs:?}
{extra}
[[keys]]
id = "campaign-key"
path = {key:?}

[[namespaces]]
id = "campaign/local"
operations = ["contains", "read", "put"]
object_kinds = {kinds}

[[nodes]]
id = "encrypted"
[nodes.spec]
kind = "encrypted-directory"
root = {objects:?}
maximum_logical_object_bytes = 67108864
key_id = "campaign-key"

[[nodes]]
id = "namespace"
[nodes.spec]
kind = "namespaced"
child = "encrypted"
namespace = "campaign/local"

[[nodes]]
id = "profile"
[nodes.spec]
kind = "profile-validated"
child = "namespace"
policy = "crucible.campaign.object-profile.v1"
"#,
                refs = self.refs,
                key = self.key,
                objects = self.objects,
            ),
        )
        .expect("write campaign store deployment");
        fs::set_permissions(&deployment, fs::Permissions::from_mode(0o600))
            .expect("secure campaign store deployment");
        deployment
    }

    fn write_s3_credentials(&self, expiry: Option<u64>) -> PathBuf {
        let path = self.root.join("s3-credentials.toml");
        let expiry = expiry
            .map(|seconds| format!("expires_at_unix_seconds = {seconds}\n"))
            .unwrap_or_default();
        fs::write(
            &path,
            format!(
                r#"schema = "crucible.campaign-s3-credentials"
version = 1
access_key_id = "CAMPAIGNACCESSKEY"
secret_access_key = "campaign-secret-access-key"
session_token = "campaign-session-token"
{expiry}"#,
            ),
        )
        .expect("write S3 credentials");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("secure S3 credentials");
        path
    }

    fn write_s3_deployment(
        &self,
        required_endpoint: &str,
        configured_endpoint: &str,
        credential_path: &Path,
        endpoint_url: &str,
    ) -> PathBuf {
        let deployment = self.root.join("store-s3.toml");
        let kinds = all_object_kinds_toml();
        fs::write(
            &deployment,
            format!(
                r#"schema = "crucible.campaign-repository-store"
version = 2
root = "profile"
admitted_kinds = {kinds}

[s3_ref]
endpoint = {required_endpoint:?}
bucket = "campaign-store"
prefix = "campaign/refs"

[[s3_endpoints]]
id = {configured_endpoint:?}
region = "us-west-2"
endpoint_url = {endpoint_url:?}
force_path_style = true
credential_path = {credential_path:?}
maximum_queued_commands = 8
maximum_in_flight_operations = 2
maximum_retained_command_bytes = 134217728
operation_timeout_ms = 1000
strong_cas_conformance = true

[[nodes]]
id = "s3"
[nodes.spec]
kind = "s3"
endpoint = {required_endpoint:?}
bucket = "campaign-store"
prefix = "campaign/objects"
maximum_logical_object_bytes = 67108864
multipart_part_bytes = 5242880

[[nodes]]
id = "profile"
[nodes.spec]
kind = "profile-validated"
child = "s3"
policy = "crucible.campaign.object-profile.v1"
"#,
            ),
        )
        .expect("write S3 deployment");
        fs::set_permissions(&deployment, fs::Permissions::from_mode(0o600))
            .expect("secure S3 deployment");
        deployment
    }
}

fn all_object_kinds_toml() -> String {
    let kinds = CAMPAIGN_STORE_OBJECT_KINDS
        .into_iter()
        .map(|kind| format!("{:?}", kind.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{kinds}]")
}
