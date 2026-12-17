//! Nesting security gates: `child.sock` verb allowlist, `SO_PEERCRED` UID slot
//! verification, ancestor-chain monotonic attenuation, and disclosure-domain
//! helpers.
//!
//! Every mutating verb admitted over `/run/aos-sandbox/<parent_id>/child.sock`
//! (`create`, `fork`, `configure`, `attach`, `allow`, `roots`) invokes
//! [`check_nesting_attenuation`] **while holding `host_lock()`**, eliminating
//! TOCTOU races across concurrent child creations and post-create mutations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::layout::run_dir;
use aos_sandbox_core::nesting::{
    NestingRefusal, check_child_attenuated, check_child_roots_attenuated, domain_allowed,
    effective_disclosure_domain, is_strict_ancestor, join_disclosure_domains, subtree_descendants,
};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::spec::{AttachSource, Spec, Target};
use aos_sandbox_core::wire::{Request, WireResult};
use serde_json::{Value, json};

use crate::scoped_store::{load_scoped_store_state, scoped_store_state_path};
use crate::state::LoadedSandbox;
use crate::store_helper::read_base_roots;

use super::context::RequestCtx;

/// Returns `true` when `request` (and its raw wire JSON `raw_req`) is on the
/// strict positive verb allowlist for per-sandbox attenuated `child.sock`
/// connections (`CallerOrigin::Sandbox`).
///
/// Exhaustive over [`Request`] so any newly added daemon verb fails to compile
/// until explicitly classified. Explicitly denies `Share`, `ExportView`,
/// `SnapshotPublish`, `Restore` (and any `from_terrane`), `Export` with a
/// Terrane target, and every other host-privileged verb not required for
/// nested child lifecycle management. `Request::Limits` is permitted because
/// `aos-sandbox create` queries it, and `handle_limits` returns a strictly
/// attenuated parent-only envelope with zero host policy internals.
#[must_use]
pub(crate) fn sandbox_verb_allowed(request: &Request, raw_req: &Value) -> bool {
    if raw_req.get("from_terrane").is_some() {
        return false;
    }
    match request {
        Request::Create { .. }
        | Request::Start { .. }
        | Request::Stop(_)
        | Request::Freeze(_)
        | Request::Thaw(_)
        | Request::Remove(_)
        | Request::Exec { .. }
        | Request::Sessions(_)
        | Request::Status(_)
        | Request::List
        | Request::Limits
        | Request::Configure { .. }
        | Request::Attach { .. }
        | Request::Detach { .. }
        | Request::Allow { .. }
        | Request::Deny { .. }
        | Request::Roots { .. }
        | Request::Fork { .. }
        | Request::Snapshot { .. }
        | Request::Snapshots(_)
        | Request::Wait(_)
        | Request::Logs(_) => true,
        Request::Export { .. } => raw_req.get("terrane").is_none(),
        Request::Share { .. }
        | Request::ExportView { .. }
        | Request::SnapshotPublish { .. }
        | Request::Restore { .. }
        | Request::ConfigSync(_)
        | Request::Access(_)
        | Request::Stats(_)
        | Request::Events(_)
        | Request::Exports(_)
        | Request::Job { .. }
        | Request::Dial { .. }
        | Request::SnapshotDelete { .. }
        | Request::ExportDelete { .. }
        | Request::CacheClear(_)
        | Request::Repair(_) => false,
    }
}

/// Returns `true` when `peer_uid` lies strictly inside `slot`'s shifted user
/// namespace UID range `[host_uid(uid_base, slot, 0), host_uid(uid_base, slot, 0) + UID_SPAN)`.
///
/// Rejects host root (`0`), host users, and every other sandbox slot.
#[must_use]
pub(crate) fn peer_uid_in_sandbox_slot(peer_uid: u32, uid_base: u64, slot: u64) -> bool {
    let start = host_uid(uid_base, slot, 0);
    let Some(end) = start.checked_add(UID_SPAN) else {
        return false;
    };
    let uid = u64::from(peer_uid);
    uid >= start && uid < end
}

/// Ensures `/run/aos-sandbox/<id>` exists with strict `0700` permissions
/// (`root:root`) so non-root host users cannot traverse into per-sandbox
/// sockets or staging directories.
///
/// # Errors
/// Returns an error string if directory creation or chmod fails.
pub(crate) fn ensure_private_run_dir(id: u64) -> Result<PathBuf, String> {
    let dir = PathBuf::from(run_dir(id));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("create private run dir {}: {e}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod private run dir {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Builds the parent-ID map (`sandbox_id -> Option<parent_id>`) from `all`.
#[must_use]
pub(crate) fn parent_map(all: &BTreeMap<u64, LoadedSandbox>) -> BTreeMap<u64, Option<u64>> {
    all.iter()
        .map(|(&id, s)| (id, s.spec.nesting.parent))
        .collect()
}

/// Returns the ordered ancestor chain `[root_ancestor, ..., direct_parent]`
/// for `sbx`, bounded against accidental cycles.
#[must_use]
pub(crate) fn ancestor_chain_for(
    all: &BTreeMap<u64, LoadedSandbox>,
    sbx: &LoadedSandbox,
) -> Vec<u64> {
    let mut rev = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(sbx.meta.id);
    let mut cur = sbx.spec.nesting.parent;
    while let Some(pid) = cur {
        if !visited.insert(pid) {
            break;
        }
        rev.push(pid);
        cur = all.get(&pid).and_then(|p| p.spec.nesting.parent);
    }
    rev.reverse();
    rev
}

/// Walks ancestors closest-first (`[direct_parent_id, ..., root]`), failing
/// closed if any ancestor is missing from `all` or a cycle is detected.
fn walk_ancestors_closest_first(
    all: &BTreeMap<u64, LoadedSandbox>,
    direct_parent_id: u64,
    child_id: Option<u64>,
) -> Result<Vec<u64>, ()> {
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    if let Some(cid) = child_id {
        visited.insert(cid);
    }
    let mut cur = Some(direct_parent_id);
    while let Some(anc_id) = cur {
        if !visited.insert(anc_id) {
            return Err(());
        }
        let anc = all.get(&anc_id).ok_or(())?;
        chain.push(anc_id);
        cur = anc.spec.nesting.parent;
    }
    Ok(chain)
}

/// Returns the sticky `disclosure_taint` value to persist in `Meta` for an
/// effective disclosure domain (`None` for `"public"`, `Some(domain)` for
/// `"private/<name>"`).
#[must_use]
pub(crate) fn sticky_taint_for_domain(effective_domain: &str) -> Option<String> {
    if effective_domain == "public" {
        None
    } else {
        Some(effective_domain.to_string())
    }
}

/// Collects the set of Nix store root paths that sandbox `id` is already
/// authorized to expose to its nested children:
/// - `sbx.spec.roots`
/// - base roots declared in `<run_dir(id)>/lower/etc/aos-sandbox-roots` or
///   `<sbx.spec.base>/etc/aos-sandbox-roots`
/// - closure paths recorded in `/run/aos-sandbox/<id>/broker-closure.json`
/// - closure paths recorded in `/run/aos-sandbox/<id>/scoped-store.json`
#[must_use]
pub(crate) fn allowed_roots_for_sandbox(id: u64, sbx: &LoadedSandbox) -> BTreeSet<String> {
    let mut allowed: BTreeSet<String> = sbx.spec.roots.iter().cloned().collect();

    let lower_dir = PathBuf::from(run_dir(id)).join("lower");
    for root in read_base_roots(&lower_dir) {
        allowed.insert(root);
    }
    if !sbx.spec.base.starts_with("terrane:") {
        let base_path = Path::new(&sbx.spec.base);
        if base_path.is_dir() {
            for root in read_base_roots(base_path) {
                allowed.insert(root);
            }
        }
    }

    let manifest_path = PathBuf::from(run_dir(id)).join("broker-closure.json");
    if let Ok(raw) = fs::read_to_string(&manifest_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(entries) = val.get("entries").and_then(Value::as_array)
    {
        for entry in entries {
            if let Some(path) = entry.get("path").and_then(Value::as_str) {
                allowed.insert(path.to_string());
            }
        }
    }

    if let Ok(Some(state)) = load_scoped_store_state(&scoped_store_state_path(id)) {
        for path in state.closure_paths {
            allowed.insert(path);
        }
    }

    allowed
}

fn push_unique(out: &mut Vec<NestingRefusal>, refusal: NestingRefusal) {
    if !out.contains(&refusal) {
        out.push(refusal);
    }
}

/// Evaluates full ancestor-chain monotonic attenuation for a nested sandbox
/// operation (`create`, `fork`, `configure`, `attach`, `allow`, `roots`).
///
/// MUST be invoked **while holding `host_lock()`** with `all` freshly loaded
/// under that lock.
///
/// Checks:
/// - `direct_parent_id` is `caller_parent_id` or strictly inside its subtree;
/// - every `AttachSource::Export` and `Target::Sandbox` targets a sandbox
///   strictly inside `caller_parent_id`'s subtree;
/// - `effective_disclosure_domain(child_spec, child_taint)` (joined with
///   `seed_terrane_domain` if present) is valid and permitted by every ancestor;
/// - every ancestor in `[direct_parent_id, ..., root]` admits `child_spec`
///   under [`check_child_attenuated`] with transitive `subtree_descendants`
///   counting and `limits.disk + nesting.disk_pool` sub-pool reservation;
/// - every store root in `child_spec.roots` is contained in each ancestor's
///   allowed root/closure set via [`check_child_roots_attenuated`].
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn check_nesting_attenuation(
    all: &BTreeMap<u64, LoadedSandbox>,
    caller_parent_id: u64,
    direct_parent_id: u64,
    child_id: Option<u64>,
    child_spec: &Spec,
    child_taint: Option<&str>,
    seed_terrane_domain: Option<&str>,
) -> Vec<NestingRefusal> {
    let mut refusals = Vec::new();
    let parents = parent_map(all);

    if direct_parent_id != caller_parent_id
        && !is_strict_ancestor(&parents, caller_parent_id, direct_parent_id)
    {
        push_unique(&mut refusals, NestingRefusal::HostAuthorityForbidden);
        return refusals;
    }

    // Subtree-only cross-sandbox references: children may only reference
    // exports and network peers strictly beneath `caller_parent_id`.
    for att in &child_spec.attachments {
        if let AttachSource::Export { exporter, .. } = &att.source
            && !is_strict_ancestor(&parents, caller_parent_id, *exporter)
        {
            push_unique(&mut refusals, NestingRefusal::HostAuthorityForbidden);
        }
    }
    for allow in &child_spec.network.allow {
        if let Target::Sandbox(target_id) = allow.target
            && !is_strict_ancestor(&parents, caller_parent_id, target_id)
        {
            push_unique(&mut refusals, NestingRefusal::NetworkEscalation);
        }
    }

    // Compute effective child disclosure domain (base + Terrane attachments +
    // persisted sticky taint + optional `seed_terrane` domain).
    let child_domain = match effective_disclosure_domain(child_spec, child_taint) {
        Ok(dom) => match seed_terrane_domain {
            Some(seed_dom) => match join_disclosure_domains(&dom, seed_dom) {
                Ok(joined) => Some(joined),
                Err(_) => {
                    push_unique(&mut refusals, NestingRefusal::DomainEscalation);
                    None
                }
            },
            None => Some(dom),
        },
        Err(_) => {
            push_unique(&mut refusals, NestingRefusal::DomainEscalation);
            None
        }
    };

    let Ok(ancestors) = walk_ancestors_closest_first(all, direct_parent_id, child_id) else {
        push_unique(&mut refusals, NestingRefusal::DepthExhausted);
        return refusals;
    };

    for (idx, &anc_id) in ancestors.iter().enumerate() {
        let Some(anc) = all.get(&anc_id) else {
            push_unique(&mut refusals, NestingRefusal::DepthExhausted);
            continue;
        };
        let hops = u32::try_from(idx + 1).unwrap_or(u32::MAX);

        let anc_domain =
            match effective_disclosure_domain(&anc.spec, anc.meta.disclosure_taint.as_deref()) {
                Ok(dom) => dom,
                Err(_) => {
                    push_unique(&mut refusals, NestingRefusal::DomainEscalation);
                    continue;
                }
            };

        let descendants: Vec<u64> = subtree_descendants(&parents, anc_id)
            .into_iter()
            .filter(|&d| Some(d) != child_id)
            .collect();
        let active_children: u32 = descendants.len().try_into().unwrap_or(u32::MAX);

        let transitive_disk: u64 = descendants
            .iter()
            .filter_map(|d| all.get(d))
            .map(|s| s.spec.limits.disk)
            .fold(0u64, u64::saturating_add);

        // For the direct parent, reserve every existing direct sibling's
        // `limits.disk + nesting.disk_pool` so sub-pools cannot oversubscribe
        // the parent's `disk_pool`, taking `max` with transitive actual disk.
        // For higher ancestors, use transitive actual disk so an intermediate
        // parent's already-reserved `disk_pool` is not double-counted against
        // grandchildren allocated out of that sub-pool.
        let used_disk = if anc_id == direct_parent_id {
            let direct_reserved: u64 = all
                .iter()
                .filter(|&(&sid, s)| Some(sid) != child_id && s.spec.nesting.parent == Some(anc_id))
                .map(|(_, s)| s.spec.limits.disk.saturating_add(s.spec.nesting.disk_pool))
                .fold(0u64, u64::saturating_add);
            direct_reserved.max(transitive_disk)
        } else {
            transitive_disk
        };

        let effective_child_domain = child_domain.as_deref().unwrap_or("public");
        for r in check_child_attenuated(
            &anc.spec,
            &anc_domain,
            active_children,
            used_disk,
            child_spec,
            effective_child_domain,
        ) {
            push_unique(&mut refusals, r);
        }

        // Strict multi-hop depth decrement (`child.max_depth + hops <= anc.max_depth`).
        if anc.spec.nesting.max_depth < hops
            || child_spec.nesting.max_depth > anc.spec.nesting.max_depth - hops
        {
            push_unique(&mut refusals, NestingRefusal::DepthExhausted);
        }

        if let Some(seed_dom) = seed_terrane_domain
            && !domain_allowed(&anc_domain, seed_dom)
        {
            push_unique(&mut refusals, NestingRefusal::DomainEscalation);
        }

        let anc_allowed_roots = allowed_roots_for_sandbox(anc_id, anc);
        if let Err(root_refusal) =
            check_child_roots_attenuated(&anc_allowed_roots, &child_spec.roots)
        {
            push_unique(&mut refusals, root_refusal);
        }
    }

    refusals
}

/// Audits and sends a nesting attenuation `refused` response over `stream`.
pub(crate) fn send_nesting_refusals(
    ctx: &RequestCtx<'_>,
    stream: &mut UnixStream,
    verb: &str,
    sandbox: Option<u64>,
    refusals: &[NestingRefusal],
) {
    let codes: Vec<&str> = refusals.iter().map(|r| r.code()).collect();
    let record = AuditRecord {
        verb: verb.to_string(),
        sandbox,
        peer_uid: ctx.cred.uid,
        peer_pid: ctx.cred.pid,
        result: WireResult::Refused,
        created: None,
        detail: Some(codes.join(",")),
    };
    ctx.audit_and_send(
        stream,
        record,
        json!({
            "version": 1,
            "result": "refused",
            "refusals": codes,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Meta;
    use aos_sandbox_core::nesting::NestingSpec;
    use aos_sandbox_core::spec::{Allow, Attachment, InitMode, Limits, Network};
    use aos_sandbox_core::wire::{ExecCommand, JobAction};

    fn make_spec(
        name: &str,
        base: &str,
        roots: Vec<&str>,
        disk: u64,
        nesting: NestingSpec,
    ) -> Spec {
        Spec {
            version: 1,
            name: name.to_string(),
            base: base.to_string(),
            roots: roots.into_iter().map(str::to_string).collect(),
            limits: Limits {
                memory: 536_870_912,
                cpu: 200,
                tasks: 256,
                disk,
            },
            fuse: false,
            kvm: false,
            network: Network::default(),
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            init_mode: InitMode::Ephemeral,
            nesting,
        }
    }

    fn make_loaded(id: u64, spec: Spec, disclosure_taint: Option<&str>) -> LoadedSandbox {
        LoadedSandbox {
            meta: Meta {
                id,
                owner: 1000,
                slot: id,
                created: 0,
                disclosure_taint: disclosure_taint.map(str::to_string),
            },
            spec,
            access: Vec::new(),
            guest_users: BTreeMap::new(),
        }
    }

    #[test]
    fn sandbox_verb_allowlist_denies_privileged_and_terrane_verbs() {
        let empty = json!({});
        let dummy_spec = make_spec(
            "c",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base",
            vec![],
            1024,
            NestingSpec::default(),
        );

        // Explicitly denied host-privileged verbs.
        assert!(!sandbox_verb_allowed(
            &Request::Share {
                id: 1,
                grants: Vec::new()
            },
            &empty
        ));
        assert!(!sandbox_verb_allowed(
            &Request::ExportView {
                id: 1,
                name: "e".to_string()
            },
            &empty
        ));
        assert!(sandbox_verb_allowed(&Request::Limits, &empty));
        assert!(!sandbox_verb_allowed(
            &Request::SnapshotPublish {
                id: 1,
                name: "s".to_string()
            },
            &empty
        ));
        assert!(!sandbox_verb_allowed(
            &Request::Restore {
                id: 1,
                name: "s".to_string()
            },
            &empty
        ));
        assert!(!sandbox_verb_allowed(
            &Request::Restore {
                id: 1,
                name: "s".to_string()
            },
            &json!({"from_terrane": {"ref": "heads/main", "domain": "public"}})
        ));
        assert!(!sandbox_verb_allowed(
            &Request::Export {
                id: 1,
                name: "e".to_string(),
                subpath: String::new()
            },
            &json!({"terrane": {"ref": "heads/main", "domain": "public"}})
        ));
        assert!(!sandbox_verb_allowed(&Request::ConfigSync(1), &empty));
        assert!(!sandbox_verb_allowed(
            &Request::Job {
                id: 1,
                job: 0,
                action: JobAction::List
            },
            &empty
        ));

        // Permitted nested lifecycle verbs (including non-Terrane subtree Export).
        assert!(sandbox_verb_allowed(
            &Request::Export {
                id: 1,
                name: "e".to_string(),
                subpath: String::new()
            },
            &empty
        ));
        assert!(sandbox_verb_allowed(
            &Request::Create {
                spec: dummy_spec.clone(),
                grants: Vec::new(),
                seed: false
            },
            &empty
        ));
        assert!(sandbox_verb_allowed(
            &Request::Configure {
                id: 1,
                spec: dummy_spec
            },
            &empty
        ));
        assert!(sandbox_verb_allowed(
            &Request::Exec {
                id: 1,
                command: ExecCommand {
                    argv: vec!["/bin/true".to_string()],
                    env: Vec::new(),
                    user: None,
                    group: None,
                    workdir: None,
                    tty: false,
                    detach: false,
                    limit: 0,
                }
            },
            &empty
        ));
        assert!(sandbox_verb_allowed(&Request::List, &empty));
        assert!(sandbox_verb_allowed(&Request::Wait(1), &empty));
        assert!(sandbox_verb_allowed(&Request::Logs(1), &empty));
    }

    #[test]
    fn peer_uid_slot_check_rejects_root_host_users_and_other_slots() {
        let uid_base = 1_073_741_824u64;
        let slot1_start = host_uid(uid_base, 1, 0) as u32;
        assert!(!peer_uid_in_sandbox_slot(0, uid_base, 1));
        assert!(!peer_uid_in_sandbox_slot(1000, uid_base, 1));
        assert!(!peer_uid_in_sandbox_slot(slot1_start - 1, uid_base, 1));
        assert!(peer_uid_in_sandbox_slot(slot1_start, uid_base, 1));
        assert!(peer_uid_in_sandbox_slot(slot1_start + 1000, uid_base, 1));
        assert!(peer_uid_in_sandbox_slot(slot1_start + 65_535, uid_base, 1));
        assert!(!peer_uid_in_sandbox_slot(slot1_start + 65_536, uid_base, 1));
    }

    #[test]
    fn ancestor_chain_attenuation_enforces_transitive_counts_disk_roots_domains_and_subtree() {
        let base = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base";
        let root_a = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-tool-a";
        let root_b = "/nix/store/cccccccccccccccccccccccccccccccc-tool-b";

        let mut all = BTreeMap::new();
        // Root parent 10: max_depth=2, max_children=2, disk_pool=2048, domain=public, roots=[root_a].
        all.insert(
            10,
            make_loaded(
                10,
                make_spec(
                    "root",
                    base,
                    vec![root_a],
                    1024,
                    NestingSpec {
                        max_depth: 2,
                        max_children: 2,
                        parent: None,
                        disk_pool: 2048,
                        build_broker: false,
                    },
                ),
                None,
            ),
        );
        // Unrelated sibling 99 outside subtree.
        all.insert(
            99,
            make_loaded(
                99,
                make_spec("outside", base, vec![], 1024, NestingSpec::default()),
                None,
            ),
        );
        // Direct child 11 under 10: max_depth=1, max_children=2, disk=1024, disk_pool=1024.
        all.insert(
            11,
            make_loaded(
                11,
                make_spec(
                    "child",
                    base,
                    vec![root_a],
                    1024,
                    NestingSpec {
                        max_depth: 1,
                        max_children: 2,
                        parent: Some(10),
                        disk_pool: 1024,
                        build_broker: false,
                    },
                ),
                None,
            ),
        );

        // 1. Valid grandchild under 11 fits in 11's sub-pool (1024) and 10's transitive budget (1024+1024=2048).
        let grandchild = make_spec(
            "gc1",
            base,
            vec![root_a],
            1024,
            NestingSpec {
                max_depth: 0,
                max_children: 0,
                parent: Some(11),
                disk_pool: 0,
                build_broker: false,
            },
        );
        assert!(check_nesting_attenuation(&all, 11, 11, None, &grandchild, None, None).is_empty());

        // 2. Adding a second direct child under 10 fails DiskPoolExhausted because 11 already reserved 1024+1024=2048.
        let child2 = make_spec(
            "child2",
            base,
            vec![root_a],
            1,
            NestingSpec {
                max_depth: 0,
                max_children: 0,
                parent: Some(10),
                disk_pool: 0,
                build_broker: false,
            },
        );
        assert!(
            check_nesting_attenuation(&all, 10, 10, None, &child2, None, None)
                .contains(&NestingRefusal::DiskPoolExhausted)
        );

        // 3. Root escalation (`root_b` not in parent's allowed roots) must be refused.
        let mut bad_root = grandchild.clone();
        bad_root.roots = vec![root_b.to_string()];
        assert!(
            check_nesting_attenuation(&all, 11, 11, None, &bad_root, None, None)
                .contains(&NestingRefusal::RootEscalation)
        );

        // 4. `seed_terrane` private domain under public parent must be refused.
        assert!(
            check_nesting_attenuation(
                &all,
                11,
                11,
                None,
                &grandchild,
                None,
                Some("private/secret")
            )
            .contains(&NestingRefusal::DomainEscalation)
        );

        // 5. Export attachment or Target::Sandbox outside caller's subtree must be refused.
        let mut bad_export = grandchild.clone();
        bad_export.attachments.push(Attachment {
            name: "leak".to_string(),
            source: AttachSource::Export {
                exporter: 99,
                name: "out".to_string(),
            },
            write: false,
            noexec: true,
        });
        assert!(
            check_nesting_attenuation(&all, 11, 11, None, &bad_export, None, None)
                .contains(&NestingRefusal::HostAuthorityForbidden)
        );

        let mut bad_peer = grandchild.clone();
        bad_peer.network.allow.push(Allow {
            target: Target::Sandbox(99),
            port: None,
            proto: None,
        });
        assert!(
            check_nesting_attenuation(&all, 11, 11, None, &bad_peer, None, None)
                .contains(&NestingRefusal::NetworkEscalation)
        );

        // 6. Transitive child limit enforced on root ancestor 10 (max_children=2):
        //    with 11 and 12 already existing, 11 cannot spawn 13 even though 11's own max_children=2.
        all.insert(
            12,
            make_loaded(
                12,
                make_spec(
                    "gc1",
                    base,
                    vec![root_a],
                    512,
                    NestingSpec {
                        max_depth: 0,
                        max_children: 0,
                        parent: Some(11),
                        disk_pool: 0,
                        build_broker: false,
                    },
                ),
                None,
            ),
        );
        let gc2 = make_spec(
            "gc2",
            base,
            vec![root_a],
            256,
            NestingSpec {
                max_depth: 0,
                max_children: 0,
                parent: Some(11),
                disk_pool: 0,
                build_broker: false,
            },
        );
        assert!(
            check_nesting_attenuation(&all, 11, 11, None, &gc2, None, None)
                .contains(&NestingRefusal::ChildLimitReached)
        );

        // 7. Reconfiguring existing child 12 (`child_id = Some(12)`) excludes self from count and passes!
        assert!(check_nesting_attenuation(&all, 11, 11, Some(12), &gc2, None, None).is_empty());

        // 8. Ancestor chain ordering for nested systemd slices.
        assert_eq!(ancestor_chain_for(&all, &all[&10]), Vec::<u64>::new());
        assert_eq!(ancestor_chain_for(&all, &all[&11]), vec![10]);
        assert_eq!(ancestor_chain_for(&all, &all[&12]), vec![10, 11]);
    }
}
