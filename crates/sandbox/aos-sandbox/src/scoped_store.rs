//! Synthesized per-sandbox `.trnindex` `/nix/store` mounts over host-side
//! `terrane-fuse` (`FOPEN_PASSTHROUGH`) and per-domain `terrane-cached` routing.
//!
//! Never mounts `/run/terrane/cache.sock` inside any sandbox. Instead, the host
//! compiles a synthetic `.trnindex` containing **only** the verified,
//! reference-closed Nix store closure for a sandbox, acquires a root-delegated
//! paginated lease on that sandbox's disclosure-domain cache socket
//! (`<ipc_dir>/domains/<domain>/cache.sock`), and serves `/nix/store` read-only
//! via `terrane-fuse --passthrough --uid <slot> --gid <slot>`.
//!
//! Because `Lookup`/`Getattr`/`Readdir` execute 100% in memory against the
//! compiled `.trnindex`, probing any store path outside the sandbox's closure
//! returns `ENOENT` with zero cache IPC (zero existence oracle).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_sandbox_core::store_plan::{StoreGraph, is_closed};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_index::{IndexBuilder, IndexView};
use terrane_surfaces::nix::catalog::{NixBinding, NixBindingWalMeta};

use crate::terrane_bridge::{release_cache_lease, try_acquire_cache_lease_delegated};

/// Default system UID for the unprivileged `terrane-fuse` daemon on AOS.
pub const DEFAULT_TERRANE_FUSE_UID: u32 = 424;

/// Default lease TTL (seconds) for a mounted sandbox `/nix/store` FUSE view.
pub const SCOPED_STORE_LEASE_TTL_SECS: u64 = 86_400;

/// Resolves the isolated per-domain `terrane-cached` IPC directory for `domain`.
///
/// - `"public"` prefers `<ipc_dir>/domains/public` when present and falls back
///   to `<ipc_dir>` for single-domain hosts.
/// - `"private/<name>"` and `"private:<name>"` map strictly to
///   `<ipc_dir>/domains/private-<name>` and **never** fall back to the public
///   `cache.sock`.
///
/// # Errors
///
/// Returns an error string if `domain` is empty, malformed, or contains path
/// traversal characters.
pub fn domain_cache_ipc_dir(ipc_dir: &Path, domain: &str) -> Result<PathBuf, String> {
    if domain == "public" {
        let dedicated = ipc_dir.join("domains").join("public");
        if dedicated.join("cache.sock").exists() {
            return Ok(dedicated);
        }
        return Ok(ipc_dir.to_path_buf());
    }

    let raw_name = domain
        .strip_prefix("private/")
        .or_else(|| domain.strip_prefix("private:"))
        .ok_or_else(|| {
            format!(
                "unsupported disclosure domain `{domain}` (expected `public` or `private/<name>`)"
            )
        })?;

    if raw_name.is_empty()
        || raw_name.len() > 63
        || raw_name == "."
        || raw_name == ".."
        || raw_name == "public"
        || !raw_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(format!("invalid private disclosure domain `{domain}`"));
    }

    let slug = format!("private-{}", raw_name.replace('.', "-"));
    Ok(ipc_dir.join("domains").join(slug))
}

fn binding_content_ref(binding: &NixBinding) -> ContentRef {
    NixBindingWalMeta::decode(&binding.variant.metadata)
        .map_or(ContentRef::Inline(binding.nar_hash), |wm| wm.nar_content_ref)
}

/// Projects a canonicalized Nix closure into a canonical virtual `/nix/store`
/// [`Node::Dir`] whose entries are sorted strictly ascending by `<hash>-<name>`
/// (`StorePath::base()`), directly consumable by [`IndexBuilder::compile`].
///
/// For each binding in `closure`, if `subtrees` contains an unpacked canonical
/// [`Node`] keyed by `store_path.hash`, that subtree is mounted at
/// `<hash>-<name>`; otherwise a regular [`Node::File`] referencing the
/// binding's `TRNPACK` NAR [`ContentRef`] (decoded from [`NixBindingWalMeta`]
/// in `variant.metadata`, falling back to `ContentRef::Inline(binding.nar_hash)`)
/// with size `binding.nar_size` is emitted.
///
/// # Errors
///
/// Returns an error string if any store path is invalid, duplicate base names
/// collide, or any provided subtree is not canonical.
pub fn build_virtual_store_tree(
    closure: &BTreeMap<Vec<u8>, NixBinding>,
    subtrees: &BTreeMap<Vec<u8>, Node>,
) -> Result<Node, String> {
    let mut sorted_entries: BTreeMap<Vec<u8>, Node> = BTreeMap::new();

    for (store_hash, binding) in closure {
        if !binding.store_path.is_valid() {
            return Err(format!(
                "invalid virtual store path for {}",
                String::from_utf8_lossy(store_hash)
            ));
        }

        let base_name = binding.store_path.base();
        let child = match subtrees.get(store_hash) {
            Some(node) => {
                if !node.is_canonical() {
                    return Err(format!(
                        "non-canonical virtual store subtree for {}",
                        String::from_utf8_lossy(store_hash)
                    ));
                }
                node.clone()
            }
            None => Node::File {
                executable: false,
                size: binding.nar_size,
                content: binding_content_ref(binding),
            },
        };

        if sorted_entries.insert(base_name, child).is_some() {
            return Err(format!(
                "duplicate virtual store entry for {}",
                String::from_utf8_lossy(store_hash)
            ));
        }
    }

    let root = Node::Dir(sorted_entries.into_iter().collect());
    if !root.is_canonical() {
        return Err("virtual /nix/store root tree is not canonical".to_owned());
    }

    Ok(root)
}

/// Output of compiling a verified, reference-closed per-sandbox `/nix/store`
/// structural index (`.trnindex`) and its required cache lease keys.
#[derive(Debug, Clone)]
pub struct CompiledScopedStore {
    /// Validated binary `.trnindex` bytes ready to pass to `terrane-fuse`.
    pub index_bytes: Vec<u8>,
    /// Deduplicated `(sealed_id, content_ref)` digests to pin in `terrane-cached`.
    pub lease_keys: Vec<Digest>,
    /// Sorted full `/nix/store/<hash>-<name>` paths included in this view.
    pub closure_paths: Vec<String>,
}

/// Verifies that `closure` is reference-closed (`store_plan::is_closed`),
/// projects it into a canonical virtual `/nix/store` directory tree, compiles
/// a binary `.trnindex`, validates it via [`IndexView::validate_mount`], and
/// collects all content and sealed-file lease digests.
///
/// # Errors
///
/// Returns an error string if `closure` is not reference-closed, contains
/// invalid store paths or non-canonical subtrees, or fails `.trnindex`
/// compilation/validation.
pub fn compile_scoped_store_index<F>(
    closure: &BTreeMap<Vec<u8>, NixBinding>,
    subtrees: &BTreeMap<Vec<u8>, Node>,
    sealing_fn: F,
) -> Result<CompiledScopedStore, String>
where
    F: Fn(&ContentRef) -> Digest,
{
    // Verify reference closure against `aos_sandbox_core::store_plan::is_closed`
    // before projecting any entries into `.trnindex`.
    let mut graph_entries: Vec<(String, Vec<String>)> = Vec::with_capacity(closure.len());
    let mut member_paths: Vec<String> = Vec::with_capacity(closure.len());
    for binding in closure.values() {
        let full_path = String::from_utf8(binding.store_path.full(terrane_nar::DEFAULT_STORE_DIR))
            .map_err(|_| "non-UTF-8 store path in closure".to_owned())?;
        let mut refs = Vec::with_capacity(binding.refs.len());
        for (ref_path, _ref_hash) in &binding.refs {
            let rendered = String::from_utf8(ref_path.full(terrane_nar::DEFAULT_STORE_DIR))
                .map_err(|_| "non-UTF-8 reference store path in closure".to_owned())?;
            refs.push(rendered);
        }
        graph_entries.push((full_path.clone(), refs));
        member_paths.push(full_path);
    }
    let graph = StoreGraph::from_entries(graph_entries);
    member_paths.sort();
    member_paths.dedup();

    if !is_closed(&graph, &member_paths) {
        return Err("scoped /nix/store closure is not reference-closed".to_owned());
    }

    let root_node = build_virtual_store_tree(closure, subtrees)
        .map_err(|err| format!("build virtual /nix/store tree: {err}"))?;

    let mut lease_key_set: BTreeSet<Digest> = BTreeSet::new();
    collect_node_lease_keys(&root_node, &sealing_fn, &mut lease_key_set);

    let index_bytes = IndexBuilder::compile(&root_node, |cref| sealing_fn(cref))
        .map_err(|err| format!("compile scoped store .trnindex: {err}"))?;
    let _view = IndexView::validate_mount(&index_bytes)
        .map_err(|err| format!("validate compiled scoped store .trnindex: {err}"))?;

    Ok(CompiledScopedStore {
        index_bytes,
        lease_keys: lease_key_set.into_iter().collect(),
        closure_paths: member_paths,
    })
}

fn collect_node_lease_keys<F>(node: &Node, sealing_fn: &F, out: &mut BTreeSet<Digest>)
where
    F: Fn(&ContentRef) -> Digest,
{
    match node {
        Node::File { content, .. } => {
            let ref_digest = match content {
                ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
            };
            out.insert(ref_digest);
            out.insert(sealing_fn(content));
        }
        Node::Dir(entries) => {
            for (_name, child) in entries {
                collect_node_lease_keys(child, sealing_fn, out);
            }
        }
        Node::Symlink(_) => {}
    }
}

/// Atomically writes compiled `.trnindex` bytes to `index_path` (mode `0644`)
/// via sibling tempfile + `sync_all` + `rename` so a following-mode
/// `terrane-fuse` process can reload cleanly on `SIGHUP`.
///
/// # Errors
///
/// Returns an error string if directory creation, writing, fsyncing, or
/// renaming fails.
pub fn write_atomic_scoped_index(index_path: &Path, index_bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = index_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create index parent dir {}: {e}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        index_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("store.trnindex"),
        std::process::id()
    );
    let tmp_path = index_path.with_file_name(tmp_name);
    let mut file = File::create(&tmp_path)
        .map_err(|e| format!("create temp index {}: {e}", tmp_path.display()))?;
    file.write_all(index_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write/sync temp index {}: {e}", tmp_path.display()))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod temp index {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, index_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "atomic rename {} -> {}: {e}",
            tmp_path.display(),
            index_path.display()
        )
    })?;
    Ok(())
}

/// Parameters for mounting or atomically reloading a per-sandbox read-only
/// `terrane-fuse` `/nix/store` view.
#[derive(Debug, Clone)]
pub struct ScopedStoreMountSpec<'a> {
    /// Disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: &'a str,
    /// Root Terrane IPC directory (contains `domains/<slug>/cache.sock`).
    pub terrane_ipc_dir: &'a Path,
    /// Path to write the compiled `.trnindex` file.
    pub index_path: &'a Path,
    /// Target read-only `/nix/store` mountpoint for the sandbox.
    pub mountpoint: &'a Path,
    /// Host UID corresponding to guest UID 0 for this sandbox slot.
    pub slot_uid: u32,
    /// Host GID corresponding to guest GID 0 for this sandbox slot.
    pub slot_gid: u32,
    /// Host UID of the unprivileged `terrane-fuse` process receiving the delegated lease.
    pub fuse_uid: u32,
    /// Optional PID of an already-running `terrane-fuse --mode following` daemon
    /// to reload via `SIGHUP` (`MOVE_MOUNT_BENEATH`) instead of spawning a new one.
    pub existing_fuse_pid: Option<u32>,
}

/// Result of mounting or reloading a scoped `/nix/store` FUSE view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveScopedStore {
    /// PID of the `terrane-fuse` daemon serving the mount.
    pub fuse_pid: u32,
    /// Delegated `terrane-cached` lease ID pinning the closure keys, if acquired.
    pub lease_id: Option<u64>,
    /// Domain-scoped `terrane-cached` IPC directory used for this mount.
    pub cache_ipc_dir: PathBuf,
}

/// Persists `compiled` to `spec.index_path`, acquires a root-delegated
/// paginated lease on the domain-isolated `terrane-cached` socket, and either
/// signals `SIGHUP` to reload an active `terrane-fuse --mode following` process
/// (triggering `MOVE_MOUNT_BENEATH`) or spawns a fresh `terrane-fuse` server
/// with `--passthrough --uid <slot_uid> --gid <slot_gid>`.
///
/// # Errors
///
/// Returns an error string if the domain is invalid, writing the index fails,
/// lease acquisition returns a protocol error, or spawning/reloading
/// `terrane-fuse` fails.
pub fn mount_or_reload_scoped_store(
    spec: &ScopedStoreMountSpec<'_>,
    compiled: &CompiledScopedStore,
) -> Result<ActiveScopedStore, String> {
    let cache_ipc_dir = domain_cache_ipc_dir(spec.terrane_ipc_dir, spec.domain)?;
    write_atomic_scoped_index(spec.index_path, &compiled.index_bytes)?;

    let lease_id = try_acquire_cache_lease_delegated(
        &cache_ipc_dir,
        &compiled.lease_keys,
        SCOPED_STORE_LEASE_TTL_SECS,
        Some(spec.fuse_uid),
    )?;

    if let Some(pid) = spec.existing_fuse_pid {
        // SAFETY: Sending SIGHUP to the known `terrane-fuse --mode following` PID
        // triggers an atomic `MOVE_MOUNT_BENEATH` swap onto the newly written `.trnindex`.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) };
        if rc == 0 {
            return Ok(ActiveScopedStore {
                fuse_pid: pid,
                lease_id,
                cache_ipc_dir,
            });
        }
    }

    fs::create_dir_all(spec.mountpoint).map_err(|e| {
        format!(
            "create scoped store mountpoint {}: {e}",
            spec.mountpoint.display()
        )
    })?;

    let cache_sock = cache_ipc_dir.join("cache.sock");
    let mut cmd = Command::new("terrane-fuse");
    cmd.arg("--index")
        .arg(spec.index_path)
        .arg("--mountpoint")
        .arg(spec.mountpoint)
        .arg("--cache-socket")
        .arg(&cache_sock)
        .arg("--mode")
        .arg("following")
        .arg("--passthrough")
        .arg("--uid")
        .arg(spec.slot_uid.to_string())
        .arg("--gid")
        .arg(spec.slot_gid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(lid) = lease_id {
        cmd.arg("--lease").arg(lid.to_string());
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(lid) = lease_id {
                release_cache_lease(&cache_ipc_dir, lid);
            }
            return Err(format!("spawn terrane-fuse for scoped /nix/store: {err}"));
        }
    };

    Ok(ActiveScopedStore {
        fuse_pid: child.id(),
        lease_id,
        cache_ipc_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_catalog::provenance::Variant;
    use terrane_catalog::wal::EntryKind;
    use terrane_nar::StorePath;

    fn sample_binding(hash: &str, name: &str, refs: Vec<(StorePath, Digest)>) -> NixBinding {
        NixBinding {
            store_path: StorePath {
                hash: hash.as_bytes().to_vec(),
                name: name.as_bytes().to_vec(),
            },
            nar_hash: Digest::new([0x11; 32]),
            nar_size: 128,
            refs,
            narinfo: Vec::new(),
            variant: Variant {
                ns: b"nix".to_vec(),
                key: hash.as_bytes().to_vec(),
                variant_id: Digest::new([0x33; 32]),
                content_id: Digest::new([0x11; 32]),
                unsigned_payload_hash: Digest::new([0x44; 32]),
                writer_token_id: Digest::new([0x55; 32]),
                metadata: Vec::new(),
                labels: Vec::new(),
                raw_signature: Vec::new(),
                attested_at: 1,
                kind: EntryKind::Live,
            },
        }
    }

    #[test]
    fn domain_cache_ipc_dir_isolates_private_domains_from_public_socket() {
        let base = Path::new("/run/terrane");
        assert_eq!(
            domain_cache_ipc_dir(base, "public").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane")
        );
        assert_eq!(
            domain_cache_ipc_dir(base, "private/team-a").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane/domains/private-team-a")
        );
        assert_eq!(
            domain_cache_ipc_dir(base, "private:ops.prod").unwrap_or_else(|e| panic!("{e}")),
            PathBuf::from("/run/terrane/domains/private-ops-prod")
        );
        assert!(domain_cache_ipc_dir(base, "private/..").is_err());
        assert!(domain_cache_ipc_dir(base, "private/public").is_err());
        assert!(domain_cache_ipc_dir(base, "tenant:foo").is_err());
    }

    #[test]
    fn compile_scoped_store_index_enforces_closure_and_validates_trnindex() {
        let h_dep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h_app = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let dep_path = StorePath {
            hash: h_dep.as_bytes().to_vec(),
            name: b"glibc-2.40".to_vec(),
        };

        // Missing dependency must fail closed!
        let mut unclosed = BTreeMap::new();
        unclosed.insert(
            h_app.as_bytes().to_vec(),
            sample_binding(
                h_app,
                "hello-1.0",
                vec![(dep_path.clone(), Digest::new([0x11; 32]))],
            ),
        );
        assert!(
            compile_scoped_store_index(&unclosed, &BTreeMap::new(), |_| Digest::new([0x99; 32]))
                .is_err()
        );

        // Complete reference-closed set compiles and validates cleanly.
        let mut closed = unclosed;
        closed.insert(
            h_dep.as_bytes().to_vec(),
            sample_binding(h_dep, "glibc-2.40", Vec::new()),
        );
        let compiled = compile_scoped_store_index(&closed, &BTreeMap::new(), |cref| match cref {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
        })
        .unwrap_or_else(|e| panic!("compile closed store: {e}"));

        assert_eq!(
            compiled.closure_paths,
            vec![
                format!("/nix/store/{h_dep}-glibc-2.40"),
                format!("/nix/store/{h_app}-hello-1.0"),
            ]
        );
        assert!(!compiled.lease_keys.is_empty());

        // Validate lookup against compiled `.trnindex`: included paths exist,
        // unincluded paths return None with zero cache IPC.
        let view = IndexView::validate_mount(&compiled.index_bytes)
            .unwrap_or_else(|e| panic!("validate view: {e}"));
        assert!(
            view.lookup_child(0, format!("{h_app}-hello-1.0").as_bytes())
                .is_some()
        );
        assert!(
            view.lookup_child(0, b"cccccccccccccccccccccccccccccccc-secret-pkg")
                .is_none()
        );
    }
}
