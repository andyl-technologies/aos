//! Unit tests for static-origin surface upload ordering, conflict handling, and receipt paths.

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types::RegistryPublicationObjectInput;
use aos_registry_authoring::registry::hub_publication::inventory::PinnedPublication;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlannedSurface, SurfaceKind, SurfaceRole};
use url::Url;

use super::{StaticSurface, receipt_path, upload_rank};

fn input(path: &str, kind: &str) -> RegistryPublicationObjectInput {
    RegistryPublicationObjectInput {
        path: path.into(),
        kind: kind.into(),
        ..Default::default()
    }
}

#[test]
fn uploads_order_payloads_before_pointers_and_head_last() {
    let mut objects = vec![
        input("HEAD", "mutable_pointer"),
        input("info/refs", "mutable_pointer"),
        input("objects/info/packs", "mutable_pointer"),
        input("nar/a.nar.zst", "immutable"),
        input("tuf/1.root.json", "immutable"),
    ];
    objects.sort_by_key(|object| (upload_rank(object), object.path.clone()));
    let order: Vec<_> = objects.iter().map(|object| object.path.as_str()).collect();
    assert_eq!(
        order,
        [
            "nar/a.nar.zst",
            "tuf/1.root.json",
            "objects/info/packs",
            "info/refs",
            "HEAD"
        ]
    );
}

#[tokio::test]
async fn immutable_backend_conflict_preserves_bytes_and_withholds_head() {
    use sha2::{Digest as _, Sha256};

    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(source.path().join("objects/aa")).unwrap();
    std::fs::create_dir_all(destination.path().join("objects/aa")).unwrap();
    std::fs::write(source.path().join("objects/aa/object"), b"admitted object").unwrap();
    std::fs::write(source.path().join("HEAD"), b"new head").unwrap();
    std::fs::write(
        destination.path().join("objects/aa/object"),
        b"foreign object",
    )
    .unwrap();
    std::fs::write(destination.path().join("HEAD"), b"old head").unwrap();
    let object = RegistryPublicationObjectInput {
        path: "objects/aa/object".into(),
        kind: "immutable".into(),
        byte_size: 15,
        sha256: hex::encode(Sha256::digest(b"admitted object")),
        media_type: "application/octet-stream".into(),
    };
    let head = RegistryPublicationObjectInput {
        path: "HEAD".into(),
        kind: "mutable_pointer".into(),
        byte_size: 8,
        sha256: hex::encode(Sha256::digest(b"new head")),
        media_type: "text/plain".into(),
    };
    let pinned = PinnedPublication {
        request: aos_hub_client::hub_types::BeginRegistryPublicationRequest {
            objects: vec![object.clone(), head.clone()],
            ..Default::default()
        },
        root: std::fs::File::open(source.path()).unwrap().into(),
    };
    let origin = Url::from_directory_path(destination.path())
        .unwrap()
        .to_string();
    let surface = StaticSurface::connect(
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Static,
            origin,
            readback_origin: None,
            identity: "conditional-backend".into(),
        },
        "example/registry",
        &aos_nix_cache::backend::AuthOptions::default(),
        None,
    )
    .await
    .unwrap();

    let error = surface
        .upload(&pinned, &[&head, &object], &Printer::new(0, true, false))
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("conflict"));
    assert_eq!(
        std::fs::read(destination.path().join("objects/aa/object")).unwrap(),
        b"foreign object"
    );
    assert_eq!(
        std::fs::read(destination.path().join("HEAD")).unwrap(),
        b"old head"
    );
}

#[test]
fn receipts_live_under_the_bundle_digest() {
    let digest = Sha256Digest::of_bytes("bundle");
    assert_eq!(
        receipt_path(digest),
        format!("publication-receipts/{}.json", digest.hex())
    );
    assert!(aos_registry_client::registry::surface_keymap::is_machine_path(&receipt_path(digest)));
    assert!(!aos_registry_client::registry::surface_keymap::is_mutable_path(&receipt_path(digest)));
}

#[tokio::test]
async fn https_origins_are_read_only() {
    let planned = PlannedSurface {
        role: SurfaceRole::Production,
        kind: SurfaceKind::Static,
        origin: "https://cdn.example/registry".into(),
        readback_origin: None,
        identity: "cdn-1".into(),
    };
    let result = StaticSurface::connect(
        planned,
        "andyl/experimental",
        &aos_nix_cache::backend::AuthOptions::default(),
        None,
    )
    .await;
    assert!(result.is_err());
}
