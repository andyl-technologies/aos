//! Local and remote OCI container image inspection and rendering.

use std::path::Path;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_oci::{
    ArtifactFormat, PlatformSelector, RegistryReference, RemoteImageInspection, prepare_layout,
    read_verified_index, verify_layout,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use super::OUTPUT_SCHEMA;
use super::cancellation_on_signal;
use super::definition::{build_local, parse_platform, validate_definition_name};
use super::transfer::registry_client;

pub(super) async fn inspect(
    target: &str,
    platform: Option<&str>,
    raw: bool,
    hub: Option<&str>,
    token: Option<&str>,
    verbose: u8,
    printer: &Printer,
) -> Result<()> {
    let selector = parse_platform(platform)?;
    let path = Path::new(target);
    if path.exists() {
        return inspect_path(path, &selector, raw, printer);
    }

    if let Ok(reference) = RegistryReference::parse(target) {
        let client = registry_client(&reference, hub, token)?;
        let cancellation = CancellationToken::new();
        let signal = cancellation_on_signal(cancellation.clone());
        let inspected = client.inspect(&reference, &selector, &cancellation).await;
        signal.abort();
        let inspected = inspected?;
        return render_remote_inspection(target, &inspected, raw, printer);
    }

    validate_definition_name(target).with_context(|| {
        "inspect target is neither an existing path, a registry reference, nor a definition name"
    })?;
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    let produced = build_local(
        &nix,
        target,
        &selector,
        ArtifactFormat::OciLayout,
        None,
        printer,
    )?;
    inspect_path(&produced.store_path, &selector, raw, printer)
}

fn inspect_path(
    source: &Path,
    selector: &PlatformSelector,
    raw: bool,
    printer: &Printer,
) -> Result<()> {
    let prepared = prepare_layout(source)?;
    let verified = verify_layout(prepared.root(), Some(selector))?;
    render_inspection(
        prepared.root(),
        &source.display().to_string(),
        &verified,
        raw,
        printer,
    )
}

fn render_inspection(
    root: &Path,
    source: &str,
    verified: &aos_oci::VerifiedImage,
    raw: bool,
    printer: &Printer,
) -> Result<()> {
    if raw {
        let bytes = read_verified_index(root, &verified.index_digest)?;
        let value = std::str::from_utf8(&bytes).context("OCI index JSON is not UTF-8")?;
        printer.raw(value);
        return Ok(());
    }
    let output = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "inspect",
        "source": source,
        "image": verified,
    });
    if printer.json_if_active(&output) {
        return Ok(());
    }
    printer.header(&format!("Container artifact: {source}"));
    printer.kv(
        "Platform",
        &format!(
            "{}/{}",
            verified.platform.os, verified.platform.architecture
        ),
    );
    printer.kv("Index", &verified.index_digest.to_string());
    printer.kv("Manifest", &verified.manifest.digest.to_string());
    printer.kv("Layers", &verified.layers.len().to_string());
    printer.kv("Compressed bytes", &verified.compressed_bytes.to_string());
    printer.kv(
        "Uncompressed bytes",
        &verified.uncompressed_bytes.to_string(),
    );
    Ok(())
}

fn render_remote_inspection(
    source: &str,
    inspected: &RemoteImageInspection,
    raw: bool,
    printer: &Printer,
) -> Result<()> {
    if raw {
        let value = std::str::from_utf8(&inspected.raw_index_bytes)
            .context("OCI index JSON is not UTF-8")?;
        printer.raw(value);
        return Ok(());
    }
    let output = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "inspect",
        "source": source,
        "image": inspected,
    });
    if printer.json_if_active(&output) {
        return Ok(());
    }
    printer.header(&format!("Container artifact: {source}"));
    printer.kv(
        "Platform",
        &format!(
            "{}/{}",
            inspected.platform.os, inspected.platform.architecture
        ),
    );
    printer.kv("Index", &inspected.index_digest.to_string());
    printer.kv("Manifest", &inspected.manifest.digest.to_string());
    printer.kv("Layers", &inspected.layers.len().to_string());
    printer.kv("Compressed bytes", &inspected.compressed_bytes.to_string());
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use aos_http::test_server::{TestHttpServer, TestResponse};
    use aos_oci_types::{
        Annotations, Descriptor, ImageConfig, ImageIndex, ImageManifest, MediaType, Platform,
        RootFs, RootFsType, Sha256Digest, to_canonical_json,
    };
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn remote_inspect_fetches_only_index_manifest_and_config_without_downloading_layers() {
        let layer_bytes = b"very-large-layer-payload-that-must-never-be-downloaded";
        let layer_digest = Sha256Digest::digest(layer_bytes);
        let layer_desc = Descriptor {
            media_type: MediaType::OciLayerGzip,
            digest: layer_digest,
            size: layer_bytes.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        };
        let config = ImageConfig {
            architecture: "amd64".into(),
            os: "linux".into(),
            os_version: None,
            os_features: Vec::new(),
            variant: None,
            created: None,
            author: None,
            config: Default::default(),
            rootfs: RootFs {
                rootfs_type: RootFsType::Layers,
                diff_ids: vec![Sha256Digest::digest(b"uncompressed-tar")],
            },
            history: Vec::new(),
        };
        let config_bytes = to_canonical_json(&config).expect("config json");
        let config_digest = Sha256Digest::digest(&config_bytes);
        let config_desc = Descriptor {
            media_type: MediaType::OciImageConfig,
            digest: config_digest,
            size: config_bytes.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        };
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: Some(MediaType::OciImageManifest),
            artifact_type: None,
            config: config_desc.clone(),
            layers: vec![layer_desc.clone()],
            subject: None,
            annotations: Annotations::new(),
        };
        let manifest_bytes = to_canonical_json(&manifest).expect("manifest json");
        let manifest_digest = Sha256Digest::digest(&manifest_bytes);
        let manifest_desc = Descriptor {
            media_type: MediaType::OciImageManifest,
            digest: manifest_digest,
            size: manifest_bytes.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: Some(Platform::linux_amd64()),
        };
        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![manifest_desc],
            subject: None,
            annotations: Annotations::new(),
        };
        let index_bytes = to_canonical_json(&index).expect("index json");
        let index_digest = Sha256Digest::digest(&index_bytes);

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_server = Arc::clone(&seen);
        let index_bytes_srv = index_bytes.clone();
        let manifest_bytes_srv = manifest_bytes.clone();
        let config_bytes_srv = config_bytes.clone();
        let server = TestHttpServer::serve_handler(move |request| {
            seen_server
                .lock()
                .expect("seen lock")
                .push(format!("{} {}", request.method, request.target));
            if request.target == "/v2/aos/manifests/latest" {
                return TestResponse::status(200, "OK", index_bytes_srv.clone())
                    .with_header("Content-Type", MediaType::OciImageIndex.as_str())
                    .with_header("Docker-Content-Digest", index_digest.to_string());
            }
            if request.target == format!("/v2/aos/manifests/{manifest_digest}") {
                return TestResponse::status(200, "OK", manifest_bytes_srv.clone())
                    .with_header("Content-Type", MediaType::OciImageManifest.as_str())
                    .with_header("Docker-Content-Digest", manifest_digest.to_string());
            }
            if request.target == format!("/v2/aos/blobs/{config_digest}") {
                return TestResponse::status(200, "OK", config_bytes_srv.clone())
                    .with_header("Content-Type", MediaType::OciImageConfig.as_str())
                    .with_header("Docker-Content-Digest", config_digest.to_string());
            }
            if request.target == format!("/v2/aos/blobs/{layer_digest}") {
                panic!("remote inspect must never download layer blobs");
            }
            TestResponse::status(404, "Not Found", Vec::new())
        })
        .await
        .expect("mock registry");

        let authority = server
            .base_url()
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();
        let target = format!("{authority}/aos:latest");
        let printer = Printer::new(0, true, false);

        inspect(
            &target,
            Some("linux/amd64"),
            false,
            Some(&server.base_url()),
            None,
            0,
            &printer,
        )
        .await
        .expect("remote inspect succeeds without downloading layer blobs");

        let requests = seen.lock().expect("seen lock").clone();
        assert_eq!(
            requests,
            vec![
                "GET /v2/aos/manifests/latest".to_owned(),
                format!("GET /v2/aos/manifests/{manifest_digest}"),
                format!("GET /v2/aos/blobs/{config_digest}"),
            ]
        );
        assert!(
            !requests
                .iter()
                .any(|req| req.contains(&layer_digest.to_string())),
            "layer blob must never be requested during remote inspect"
        );
    }
}
