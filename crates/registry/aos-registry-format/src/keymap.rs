//! Machine-surface path and response-metadata classification.
//!
//! Producers and servers share this module so publication admission, upload
//! ordering, consistency planning, and HTTP responses use one path contract.

/// The machine-surface directory prefixes (also valid as bare paths).
const MACHINE_DIRS: [&str; 9] = [
    "info",
    "objects",
    "channels",
    "releases",
    "publication-receipts",
    "nar",
    "tuf",
    "web",
    "browse",
];

/// The only replaceable TUF object; every versioned metadata file is immutable.
const TUF_TIMESTAMP_PATH: &str = "tuf/timestamp.json";

/// Cache-control for content-addressed payloads.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
/// Cache-control for pointers and replaceable metadata.
pub const MUTABLE_CACHE_CONTROL: &str = "public, max-age=60, must-revalidate";

/// Registry-surface key namespace holding immutable OCI blobs.
///
/// Every blob lives at `oci/blobs/sha256/<64 lowercase hex>` directly under
/// this prefix. Producers, staging admission, the Hub catalog, and provider
/// inventory share this one constant so key construction, classification, and
/// scoped listing agree on the namespace boundary.
pub const OCI_BLOB_KEY_PREFIX: &str = "oci/blobs/sha256/";

/// Reports whether a relative path belongs to the machine surface.
#[must_use]
pub fn is_machine_path(path: &str) -> bool {
    path == "HEAD"
        || path == "nix-cache-info"
        || path == "index.html"
        || path.ends_with(".narinfo")
        || is_image_object_path(path)
        || MACHINE_DIRS
            .iter()
            .any(|dir| path == *dir || path.starts_with(&format!("{dir}/")))
}

/// Returns the cache-control policy for a machine path.
#[must_use]
pub fn cache_control(path: &str) -> &'static str {
    let immutable = if let Some(rest) = path.strip_prefix("objects/") {
        !rest.starts_with("info/")
            && !rest.starts_with("aos-index-v1/")
            && !is_loose_git_object_path(path)
            && !is_git_pack_index_path(path)
    } else if let Some(rest) = path.strip_prefix("web/") {
        rest != "config.json" && rest != "index.json" && !rest.starts_with("packages/")
    } else if path.starts_with("tuf/") {
        // Root, targets, delegated, and snapshot metadata are versioned by
        // filename and never change; the timestamp pointer is renewed in place.
        path != TUF_TIMESTAMP_PATH
    } else {
        (path.starts_with("releases/")
            && !is_release_object_info_path(path)
            && !is_git_pack_index_path(path))
            || path.starts_with("publication-receipts/")
            || path.starts_with("nar/")
            || is_image_object_path(path)
    };
    if immutable {
        IMMUTABLE_CACHE_CONTROL
    } else {
        MUTABLE_CACHE_CONTROL
    }
}

/// Reports whether a machine-surface path is replaceable metadata.
#[must_use]
pub fn is_mutable_path(path: &str) -> bool {
    is_machine_path(path) && cache_control(path) == MUTABLE_CACHE_CONTROL
}

/// Returns the HTTP media type for a machine path.
#[must_use]
pub fn content_type(path: &str) -> &'static str {
    if let Ok(parsed) = crate::manifest::parse_canonical_release_image_object_key(path) {
        if parsed.artifact == "metadata" {
            return "application/vnd.aos.image-info+json";
        }
        return crate::manifest::direct_image_format_spec(parsed.artifact)
            .map_or("application/octet-stream", |spec| spec.media_type);
    }
    if path.ends_with(".narinfo") {
        "text/x-nix-narinfo"
    } else if path.starts_with("images/")
        && (path.ends_with(".img.zst") || path.ends_with(".raw.zst"))
    {
        "application/vnd.aos.disk-image.raw+zstd"
    } else if path.starts_with("images/")
        && (path.ends_with(".img.xz") || path.ends_with(".raw.xz"))
    {
        "application/vnd.aos.disk-image.raw+xz"
    } else if path.starts_with("images/") && path.ends_with(".qcow2.xz") {
        "application/vnd.aos.disk-image.qcow2+xz"
    } else if path.starts_with("images/") && path.ends_with(".vmdk.xz") {
        "application/vnd.aos.disk-image.vmdk+xz"
    } else if path.starts_with("images/") && path.ends_with(".vhd.xz") {
        "application/vnd.aos.disk-image.vhd+xz"
    } else if path.ends_with(".nar.zst") || path.ends_with(".zst") {
        "application/zstd"
    } else if path.ends_with(".nar.xz") || path.ends_with(".xz") {
        "application/x-xz"
    } else if path.starts_with("images/") && path.ends_with("image-info.json") {
        "application/vnd.aos.image-info+json"
    } else if path.starts_with("images/") && path.ends_with(".qcow2") {
        "application/vnd.aos.disk-image.qcow2"
    } else if path.starts_with("images/") && path.ends_with(".vmdk") {
        "application/x-vmdk"
    } else if path.starts_with("images/") && path.ends_with(".vhd") {
        "application/vnd.aos.disk-image.vhd"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css"
    } else if path.ends_with(".js") {
        "text/javascript"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path == "info/refs" {
        // A dumb-HTTP Git server ignores the smart-protocol `service` query.
        // Git recognizes that fallback only from the exact historical media
        // type; adding a charset makes it reject the response instead.
        "text/plain"
    } else if path == "HEAD"
        || path == "nix-cache-info"
        || path.starts_with("info/")
        || is_release_object_info_path(path)
    {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// Reports whether `path` is replaceable server metadata for one release
/// object store.
#[must_use]
pub fn is_release_object_info_path(path: &str) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    matches!(
        parts.as_slice(),
        ["releases", _, _, _, "objects", "info", ..]
    )
}

/// Reports whether `path` is a SHA-256 Git loose-object location.
///
/// Git addresses the decompressed object preimage rather than its zlib wire
/// representation. A publisher may therefore replace the bytes at this path
/// with an equivalent canonical encoding without changing the object Git
/// observes.
#[must_use]
pub fn is_loose_git_object_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("objects/") else {
        return false;
    };
    let Some((directory, filename)) = rest.split_once('/') else {
        return false;
    };
    !filename.contains('/')
        && aos_core::digest::is_lower_hex_len(directory, 2)
        && aos_core::digest::is_lower_hex_len(filename, 62)
}

/// Reports whether `path` is a SHA-256 Git pack-index location.
///
/// The basename identifies the companion pack bytes, not the index encoding.
/// Different Git implementations may therefore produce equivalent `.idx`
/// bytes at the same URL. Pack payloads remain immutable; their replaceable
/// indexes use the publication pointer protocol.
#[must_use]
pub fn is_git_pack_index_path(path: &str) -> bool {
    git_pack_digest(path, ".idx").is_some()
}

/// Reports whether `path` is a content-addressed SHA-256 Git pack location.
#[must_use]
pub fn is_git_pack_path(path: &str) -> bool {
    git_pack_digest(path, ".pack").is_some()
}

fn git_pack_digest<'a>(path: &'a str, suffix: &str) -> Option<&'a str> {
    let parts = path.split('/').collect::<Vec<_>>();
    let filename = match parts.as_slice() {
        ["objects", "pack", filename] | ["releases", _, _, _, "objects", "pack", filename] => {
            *filename
        }
        _ => return None,
    };
    let digest = filename.strip_prefix("pack-")?.strip_suffix(suffix)?;
    (digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(digest)
}

fn is_image_object_path(path: &str) -> bool {
    image_object_sha256(path).is_some()
}

/// Returns the content digest encoded by any canonical immutable Hub object path.
///
/// OCI blobs deliberately remain outside [`is_machine_path`]: they are served
/// only by the registry-selected Distribution router. This classifier exists
/// for storage backends that must snapshot content-addressed bytes before
/// returning response headers.
#[must_use]
pub fn immutable_object_sha256(path: &str) -> Option<&str> {
    image_object_sha256(path).or_else(|| {
        let digest = path.strip_prefix(OCI_BLOB_KEY_PREFIX)?;
        (digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then_some(digest)
    })
}

/// Returns the content digest encoded by a canonical immutable image path.
#[must_use]
pub fn image_object_sha256(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("images/sha256/")?;
    let parts = rest.split('/').collect::<Vec<_>>();
    let digest = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let filename = |value: &str| {
        !value.is_empty()
            && value.is_ascii()
            && !value.starts_with('.')
            && !value.contains("..")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    match parts.as_slice() {
        [sha256, name] if digest(sha256) && filename(name) => Some(*sha256),
        [disk_sha256, "contracts", info_sha256, "image-info.json"] => {
            (digest(disk_sha256) && digest(info_sha256)).then_some(*info_sha256)
        }
        _ => None,
    }
}

/// Reports whether a machine path contains producer-controlled executable content.
#[must_use]
pub fn is_producer_document(path: &str) -> bool {
    path.ends_with(".html") || path.ends_with(".js")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutable_and_immutable_paths_share_one_contract() {
        for path in [
            "HEAD",
            "info/refs",
            "objects/info/packs",
            "objects/aos-index-v1/ab",
            "channels/stable/00",
            "nix-cache-info",
            "abcd.narinfo",
            "web/config.json",
            "web/index.json",
            "web/packages/aos.json",
            "tuf/timestamp.json",
            "releases/1/0/0/objects/info/packs",
            "objects/ab/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "objects/pack/pack-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.idx",
            "releases/1/0/0/objects/pack/pack-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.idx",
        ] {
            assert!(is_machine_path(path), "{path}");
            assert!(is_mutable_path(path), "{path}");
            assert_eq!(cache_control(path), MUTABLE_CACHE_CONTROL, "{path}");
        }
        for path in [
            "objects/ab/not-an-object-id",
            "releases/aos.json",
            "releases/1/0/0/objects/pack/pack-demo.pack",
            "objects/pack/pack-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pack",
            "nar/aos.nar.zst",
            "tuf/1.root.json",
            "tuf/43.targets.json",
            "tuf/19.stable.json",
            "tuf/44.snapshot.json",
            "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.qcow2",
        ] {
            assert!(is_machine_path(path), "{path}");
            assert!(!is_mutable_path(path), "{path}");
            assert_eq!(cache_control(path), IMMUTABLE_CACHE_CONTROL, "{path}");
        }
        assert!(!is_mutable_path("not/a/machine/path"));
    }

    #[test]
    fn tuf_metadata_is_machine_surface_with_one_mutable_pointer() {
        assert!(is_machine_path("tuf"));
        assert!(is_mutable_path("tuf/timestamp.json"));
        assert!(!is_mutable_path("tuf/12.root.json"));
        assert!(!is_mutable_path("tuf/timestamp.json.bak"));
        assert_eq!(content_type("tuf/44.snapshot.json"), "application/json");
        assert!(!is_machine_path("tufs/timestamp.json"));
    }

    #[test]
    fn dumb_git_advertisement_uses_the_exact_fallback_media_type() {
        assert_eq!(content_type("info/refs"), "text/plain");
        assert_eq!(content_type("HEAD"), "text/plain; charset=utf-8");
    }

    #[test]
    fn canonical_release_image_paths_are_immutable_with_exact_media_types() {
        for (leaf, expected_ct) in [
            ("raw", "application/vnd.aos.disk-image.raw+zstd"),
            ("raw-xz", "application/vnd.aos.disk-image.raw+xz"),
            ("qcow2", "application/vnd.aos.disk-image.qcow2"),
            ("qcow2-xz", "application/vnd.aos.disk-image.qcow2+xz"),
            ("vmdk", "application/x-vmdk"),
            ("vmdk-xz", "application/vnd.aos.disk-image.vmdk+xz"),
            ("vhd", "application/vnd.aos.disk-image.vhd"),
            ("vhd-xz", "application/vnd.aos.disk-image.vhd+xz"),
            ("metadata", "application/vnd.aos.image-info+json"),
        ] {
            let path = format!("releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/{leaf}");
            assert!(is_machine_path(&path), "{path}");
            assert!(!is_mutable_path(&path), "{path}");
            assert_eq!(cache_control(&path), IMMUTABLE_CACHE_CONTROL, "{path}");
            assert_eq!(content_type(&path), expected_ct, "{path}");
        }

        let sha = "a".repeat(64);
        for (filename, expected_ct) in [
            ("aos.img.zst", "application/vnd.aos.disk-image.raw+zstd"),
            ("aos.raw.zst", "application/vnd.aos.disk-image.raw+zstd"),
            ("aos.img.xz", "application/vnd.aos.disk-image.raw+xz"),
            ("aos.raw.xz", "application/vnd.aos.disk-image.raw+xz"),
            ("aos.qcow2.xz", "application/vnd.aos.disk-image.qcow2+xz"),
            ("aos.vmdk.xz", "application/vnd.aos.disk-image.vmdk+xz"),
            ("aos.vhd.xz", "application/vnd.aos.disk-image.vhd+xz"),
        ] {
            let path = format!("images/sha256/{sha}/{filename}");
            assert!(is_machine_path(&path), "{path}");
            assert!(!is_mutable_path(&path), "{path}");
            assert_eq!(content_type(&path), expected_ct, "{path}");
        }
        assert_eq!(content_type("nar/abc.nar.xz"), "application/x-xz");
    }
}
