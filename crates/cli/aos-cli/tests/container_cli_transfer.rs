//! Process-level pull/push coverage for daemon-free OCI transfers.

#![allow(clippy::expect_used)]

#[path = "../../../artifacts/aos-oci/tests/support/mod.rs"]
mod oci_support;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use aos_oci::test_support::registry_mock::{MockRegistryConfig, SeedImage, TestRegistry};
use aos_oci::{PlatformSelector, verify_layout, write_oci_archive};
use aos_oci_types::{
    CONTAINER_DSSE_SIGNATURE_NAMESPACE, ContainerRelease, Sha256Digest, to_canonical_json,
};
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Response, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::Value;

const SEED_CREDENTIAL: &str = "process-transfer-seed-credential";
const EXCHANGED_CREDENTIAL: &str = "process-transfer-registry-credential";
const SEED_AUTHORIZATION: &str = "Bearer process-transfer-seed-credential";

struct CliRegistry {
    inner: TestRegistry,
    control_calls: Arc<Mutex<Vec<String>>>,
    publication_root: Arc<Mutex<Option<String>>>,
}

impl CliRegistry {
    fn reference(&self, tag: &str) -> String {
        self.inner.tag_reference(tag)
    }
}

async fn spawn_registry(repository: &str, fixture: Option<&oci_support::Fixture>) -> CliRegistry {
    let control_calls = Arc::new(Mutex::new(Vec::new()));
    let publication_root = Arc::new(Mutex::new(None::<String>));
    let calls_hook = Arc::clone(&control_calls);
    let root_hook = Arc::clone(&publication_root);

    let pre_auth_handler = Arc::new(move |path: &str, headers: &HeaderMap, body: Bytes| {
        if path.starts_with("/aos.hub.v1.ContainerService/") {
            return Some(container_control_response(
                &calls_hook,
                &root_hook,
                path,
                headers,
                body,
            ));
        }
        if path == "/oauth2/token" {
            calls_hook
                .lock()
                .expect("control calls")
                .push(path.to_string());
            return Some(
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Body::empty())
                    .expect("oauth2 unauthorized response"),
            );
        }
        None
    });

    let seed = fixture.map(|fixture| SeedImage {
        index: &fixture.index,
        manifest: &fixture.manifest,
        manifest_digest: fixture.manifest_descriptor.digest,
        blobs: &fixture.blobs,
    });
    let inner = TestRegistry::spawn_configured(MockRegistryConfig {
        repository,
        seed,
        allowed_seed_credentials: vec![SEED_CREDENTIAL.to_string()],
        exchanged_token: EXCHANGED_CREDENTIAL.to_string(),
        pre_auth_handler: Some(pre_auth_handler),
        ..MockRegistryConfig::default()
    })
    .await;

    CliRegistry {
        inner,
        control_calls,
        publication_root,
    }
}

fn container_control_response(
    control_calls: &Mutex<Vec<String>>,
    publication_root: &Mutex<Option<String>>,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Body> {
    assert_eq!(
        headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        Some(SEED_AUTHORIZATION)
    );
    assert_eq!(
        headers
            .get("connect-protocol-version")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let request: Value = serde_json::from_slice(&body).expect("container control request");
    if path.ends_with("/BeginContainerPublication") {
        assert_eq!(request["registry"], "core");
        assert_eq!(request["repository"], "aos");
        assert_eq!(request["targetTag"], "stable");
        assert_eq!(request["idempotencyKey"], "process-release-1");
        assert!(request["containerReleaseJson"].is_string());
    } else if path.ends_with("/CommitContainerPublication") {
        assert_eq!(request["expectedResourceVersion"], "2");
        assert_eq!(request["idempotencyKey"], "process-release-1:commit");
    }
    control_calls
        .lock()
        .expect("control calls")
        .push(path.to_string());

    let ready = path.ends_with("/CommitContainerPublication");
    let root = publication_root
        .lock()
        .expect("publication root")
        .clone()
        .expect("configured publication root");
    let value = serde_json::json!({
        "publicationId": "publication-1",
        "registry": "core",
        "repository": "aos",
        "rootDigest": root,
        "catalogDigest": Sha256Digest::digest(b"catalog").to_string(),
        "topologyDigest": Sha256Digest::digest(b"topology").to_string(),
        "requiredPlacementCount": "1",
        "sourceKind": "channel",
        "state": if ready { "ready" } else { "preparing" },
        "targetTag": "stable",
        "resourceVersion": if ready { "3" } else { "2" },
        "expiresAt": "1800000000",
        "createdAt": "1700000000",
        "committedAt": if ready { "1700000001" } else { "0" },
        "confirmationHash": Sha256Digest::digest(b"confirmation").to_string(),
        "verifiedReleaseRoot": if ready { root } else { String::new() },
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&value).expect("container control response"),
        ))
        .expect("container control response")
}

fn run_aos(directory: &Path, home: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aos"))
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "")
        .output()
        .expect("run process-level aos command")
}

fn successful_json(operation: &str, output: &Output) -> Value {
    if !output.status.success() {
        let stdout = redact(&String::from_utf8_lossy(&output.stdout));
        let stderr = redact(&String::from_utf8_lossy(&output.stderr));
        panic!("container {operation} failed\nstdout: {stdout}\nstderr: {stderr}");
    }
    serde_json::from_slice(&output.stdout).expect("CLI JSON output")
}

fn assert_output_is_redacted(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !stream
                .windows(SEED_CREDENTIAL.len())
                .any(|window| window == SEED_CREDENTIAL.as_bytes()),
            "seed credential appeared in CLI output"
        );
        assert!(
            !stream
                .windows(EXCHANGED_CREDENTIAL.len())
                .any(|window| window == EXCHANGED_CREDENTIAL.as_bytes()),
            "exchanged credential appeared in CLI output"
        );
    }
}

fn redact(value: &str) -> String {
    value
        .replace(SEED_CREDENTIAL, "<redacted>")
        .replace(EXCHANGED_CREDENTIAL, "<redacted>")
}

#[test]
fn process_external_signing_never_passes_private_material_to_aos() {
    let fixture = oci_support::fixture();
    let unsigned = oci_support::add_signed_release_graph(&fixture);
    let input = oci_support::publication_signature_input(&unsigned);
    let workspace = tempfile::tempdir().expect("external-signing workspace");
    let home = workspace.path().join("home");
    fs::create_dir(&home).expect("external-signing home");
    let inputs = workspace.path().join("publication-inputs");
    oci_support::write_publication_inputs(&inputs, fixture.root(), &input);

    let prepared = workspace.path().join("container-signature.pae");
    let prepare = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "prepare-signature",
            inputs.to_str().expect("inputs path"),
            "--output",
            prepared.to_str().expect("prepared path"),
        ],
    );
    let prepare = successful_json("prepare-signature", &prepare);
    assert_eq!(prepare["operation"], "prepare-signature");
    assert_eq!(prepare["namespace"], CONTAINER_DSSE_SIGNATURE_NAMESPACE);

    let signing_key = SigningKey::from_bytes(&[61_u8; 32]);
    let signer = aos_registry_format::sshsig::trusted_key_line(
        "qualification",
        &signing_key.verifying_key(),
    );
    let signature = aos_registry_format::sshsig::sign_armored_namespace(
        &fs::read(&prepared).expect("prepared PAE"),
        &signing_key,
        CONTAINER_DSSE_SIGNATURE_NAMESPACE,
    );
    let signature_path = workspace.path().join("container-signature.pae.sig");
    fs::write(&signature_path, signature).expect("external signature");

    let bundle = workspace.path().join("final-bundle");
    let finalize = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "finalize-signature",
            inputs.to_str().expect("inputs path"),
            "--signer",
            &signer,
            "--signature",
            signature_path.to_str().expect("signature path"),
            "--output",
            bundle.to_str().expect("bundle path"),
        ],
    );
    let finalize = successful_json("finalize-signature", &finalize);
    assert_eq!(finalize["operation"], "finalize-signature");
    assert_eq!(finalize["verification"], "verified-external-sshsig");
    assert!(bundle.join("layout/oci-layout").is_file());
    assert!(bundle.join("image.oci.tar").is_file());
    let release = ContainerRelease::from_canonical_json(
        &fs::read(bundle.join("container-release.json")).expect("final release"),
    )
    .expect("canonical final release");
    input
        .validate_final_release(&release)
        .expect("final release input binding");

    let no_clobber = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "container",
            "finalize-signature",
            inputs.to_str().expect("inputs path"),
            "--signer",
            &signer,
            "--signature",
            signature_path.to_str().expect("signature path"),
            "--output",
            bundle.to_str().expect("bundle path"),
        ],
    );
    assert!(!no_clobber.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_transfers_ignore_matching_expired_hub_profiles() {
    let fixture = oci_support::fixture();
    let registry = spawn_registry("public", Some(&fixture)).await;
    let workspace = tempfile::tempdir().expect("workspace");
    let home = workspace.path().join("home");
    let config = home.join(".config/aos");
    fs::create_dir_all(&config).expect("profile directory");
    let origin = registry.inner.origin.trim_end_matches('/');
    let profile = serde_json::json!({
        "schema_version": "aos.hub.profiles/v1",
        "active_origin": origin,
        "profiles": {origin: {
            "access_token": "expired-access-secret", "access_expires_at": 0,
            "refresh_token": "expired-refresh-secret", "refresh_expires_at": 4102444800_i64
        }}
    });
    let profile_path = config.join("hub-profiles.json");
    let profile_bytes = serde_json::to_vec(&profile).expect("profile JSON");
    fs::write(&profile_path, &profile_bytes).expect("profile fixture");
    let reference = registry.reference("latest");
    let pushed = registry.reference("copied");
    for arguments in [
        vec!["--json", "container", "inspect", &reference],
        vec![
            "--json",
            "container",
            "pull",
            &reference,
            "--output",
            "pulled.oci",
        ],
        vec!["--json", "container", "push", "pulled.oci", &pushed],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_aos"))
            .args(&arguments)
            .current_dir(workspace.path())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "")
            .env("AOS_REGISTRY_ORIGIN", origin)
            .env("AOS_HUB", "http://127.0.0.1:9")
            .output()
            .expect("public registry command");
        successful_json(arguments[2], &output);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("expired-refresh-secret"));
    }
    assert_eq!(
        fs::read(&profile_path).expect("unchanged profile"),
        profile_bytes
    );
    assert!(
        registry
            .control_calls
            .lock()
            .expect("control calls")
            .is_empty()
    );

    registry
        .inner
        .state
        .require_seed
        .store(true, Ordering::SeqCst);
    let denied = run_aos(
        workspace.path(),
        &home,
        &[
            "container",
            "inspect",
            &reference,
            "--registry-origin",
            origin,
        ],
    );
    assert!(!denied.status.success());
    let error = String::from_utf8_lossy(&denied.stderr);
    assert!(error.contains("refreshing Hub profile"), "{error}");
    assert!(!error.contains("expired-refresh-secret"), "{error}");
    assert_eq!(
        *registry.control_calls.lock().expect("refresh calls"),
        vec!["/oauth2/token"]
    );

    let explicit = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "container",
            "inspect",
            &reference,
            "--registry-origin",
            origin,
            "--token",
            SEED_CREDENTIAL,
        ],
    );
    successful_json("explicit inspect", &explicit);
    assert_eq!(
        registry.control_calls.lock().expect("refresh calls").len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_pull_then_push_is_checkout_and_nix_independent() {
    let fixture = oci_support::fixture();
    let source = spawn_registry("source", Some(&fixture)).await;
    let destination = spawn_registry("destination", None).await;
    let workspace = tempfile::tempdir().expect("process workspace");
    let home = workspace.path().join("home");
    fs::create_dir(&home).expect("process home");
    assert!(!workspace.path().join("default.nix").exists());

    let source_reference = source.reference("latest");
    let pull = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "pull",
            &source_reference,
            "--hub",
            &source.inner.origin,
            "--token",
            SEED_CREDENTIAL,
            "--platform",
            "linux/amd64",
            "--output",
            "pulled.oci",
        ],
    );
    let pull_json = successful_json("pull", &pull);
    assert_eq!(pull_json["operation"], "pull");
    assert_output_is_redacted(&pull);

    let pulled = workspace.path().join("pulled.oci");
    assert_eq!(
        fs::read(pulled.join("oci-layout")).expect("pulled layout marker"),
        br#"{"imageLayoutVersion":"1.0.0"}"#
    );
    let verified = verify_layout(
        &pulled,
        Some(&PlatformSelector::parse("linux/amd64").expect("fixture platform")),
    )
    .expect("verify pulled layout");
    assert_eq!(verified.manifest.digest, fixture.manifest_descriptor.digest);
    assert_eq!(verified.layers, vec![fixture.layer_descriptor.clone()]);
    for (digest, expected) in &fixture.blobs {
        let actual = fs::read(pulled.join("blobs/sha256").join(digest.encoded()))
            .expect("pulled fixture blob");
        assert_eq!(&actual, expected, "pulled blob differs for {digest}");
    }
    write_oci_archive(&pulled, &workspace.path().join("pulled.oci.tar"))
        .expect("archive pulled layout for daemon-free push");

    let destination_reference = destination.reference("stable");
    let push = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "push",
            "pulled.oci.tar",
            &destination_reference,
            "--hub",
            &destination.inner.origin,
            "--token",
            SEED_CREDENTIAL,
            "--platform",
            "linux/amd64",
        ],
    );
    let push_json = successful_json("push", &push);
    assert_eq!(push_json["operation"], "push");
    assert_output_is_redacted(&push);

    assert_eq!(source.inner.state.token_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        destination
            .inner
            .state
            .token_requests
            .load(Ordering::SeqCst),
        1
    );
    let manifests = destination
        .inner
        .state
        .manifests
        .lock()
        .expect("destination manifests");
    let tagged_index = &manifests.get("stable").expect("stable tag upload").1;
    let published_index_digest = Sha256Digest::digest(tagged_index);
    assert_eq!(
        push_json["index_digest"],
        Value::String(published_index_digest.to_string())
    );
    drop(manifests);

    let events = destination
        .inner
        .state
        .events
        .lock()
        .expect("destination events");
    let immutable_index = format!("manifest:{published_index_digest}");
    let immutable_position = events
        .iter()
        .position(|event| event == &immutable_index)
        .expect("immutable index upload");
    let tag_position = events
        .iter()
        .position(|event| event == "manifest:stable")
        .expect("mutable tag upload");
    assert!(immutable_position < tag_position, "events: {events:?}");
    assert_eq!(events.last().map(String::as_str), Some("manifest:stable"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_publish_finalizes_complete_signed_graph_without_a_data_plane_tag_write() {
    let fixture = oci_support::fixture();
    let release = oci_support::add_signed_release_graph(&fixture);
    let registry = spawn_registry("aos", None).await;
    *registry.publication_root.lock().expect("publication root") =
        Some(release.oci.index.digest.to_string());
    let workspace = tempfile::tempdir().expect("process workspace");
    let home = workspace.path().join("home");
    fs::create_dir(&home).expect("process home");
    let sidecar = workspace.path().join("containers-v1-index.json");
    fs::write(
        &sidecar,
        to_canonical_json(&release).expect("canonical release sidecar"),
    )
    .expect("release sidecar");
    let release_value = serde_json::to_value(&release).expect("release JSON");
    let signature_input = serde_json::json!({
        "schema": "aos.container.signature-input/v2",
        "identity": release_value["identity"].clone(),
        "oci": release_value["oci"].clone(),
        "nix": release_value["nix"].clone(),
        "evidence": {
            "abilities": release_value["evidence"]["abilities"].clone(),
            "sbom": release_value["evidence"]["sbom"].clone(),
            "source": release_value["evidence"]["source"].clone(),
            "license": release_value["evidence"]["license"].clone(),
            "provenance": release_value["evidence"]["provenance"].clone(),
        },
    });
    let signature_input_path = workspace.path().join("signature-input.json");
    fs::write(
        &signature_input_path,
        to_canonical_json(&signature_input).expect("canonical signature input JSON"),
    )
    .expect("signature input");
    let reference = registry.reference("stable");

    let staged = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "publish",
            "aos",
            &reference,
            "--release",
            sidecar.to_str().expect("sidecar path"),
            "--release-layout",
            fixture.root().to_str().expect("layout path"),
            "--signature-input",
            signature_input_path.to_str().expect("signature input path"),
            "--registry",
            "core",
            "--idempotency-key",
            "process-release-1",
            "--registry-origin",
            &registry.inner.origin,
            "--registry-token",
            SEED_CREDENTIAL,
            "--stage-only",
        ],
    );
    assert_eq!(staged.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&staged.stderr).contains("--registry-stage"));
    assert_output_is_redacted(&staged);
    assert_eq!(
        registry.inner.state.token_requests.load(Ordering::SeqCst),
        0
    );
    assert!(
        registry
            .control_calls
            .lock()
            .expect("stage control calls")
            .is_empty()
    );
    assert!(
        registry
            .inner
            .state
            .events
            .lock()
            .expect("registry events")
            .is_empty()
    );
    assert!(
        registry
            .inner
            .state
            .blobs
            .lock()
            .expect("registry blobs")
            .is_empty()
    );
    assert!(
        registry
            .inner
            .state
            .manifests
            .lock()
            .expect("registry manifests")
            .is_empty()
    );

    let publish = run_aos(
        workspace.path(),
        &home,
        &[
            "--json",
            "--progress",
            "off",
            "--color",
            "never",
            "container",
            "publish",
            "aos",
            &reference,
            "--release",
            sidecar.to_str().expect("sidecar path"),
            "--release-layout",
            fixture.root().to_str().expect("layout path"),
            "--signature-input",
            signature_input_path.to_str().expect("signature input path"),
            "--registry",
            "core",
            "--idempotency-key",
            "process-release-1",
            "--registry-origin",
            &registry.inner.origin,
            "--hub",
            &registry.inner.origin,
            "--token",
            SEED_CREDENTIAL,
        ],
    );
    let output = successful_json("publish", &publish);
    assert_eq!(output["operation"], "publish");
    assert_eq!(output["verification"], "verified");
    assert_eq!(output["object_count"], 20);
    assert_eq!(
        output["verified_release_root"],
        release.oci.index.digest.to_string()
    );
    assert_output_is_redacted(&publish);

    assert_eq!(
        *registry.control_calls.lock().expect("control calls"),
        [
            "/aos.hub.v1.ContainerService/BeginContainerPublication",
            "/aos.hub.v1.ContainerService/GetContainerPublication",
            "/aos.hub.v1.ContainerService/CommitContainerPublication",
        ]
    );
    let manifests = registry
        .inner
        .state
        .manifests
        .lock()
        .expect("registry manifests");
    assert!(manifests.contains_key(&release.oci.index.digest.to_string()));
    assert!(!manifests.contains_key("stable"));
}
