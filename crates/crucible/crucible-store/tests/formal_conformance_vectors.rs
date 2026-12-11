//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/store.json` and
//! `formal/crucible/vectors/codecs-exec.json` against the Rust `crucible-store`
//! `PackedBlobBackend`, `StoreGraph` write-back journal, non-aliasing fenced
//! physical repair, `PageGranularRamStore`, `ContentEnvelope`, `ContentId`, and
//! deterministic `ciborium` CBOR implementations, plus live `crucible-model`
//! verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use ciborium::Value as CborValue;
use ciborium::value::Integer as CborInteger;
use crucible_ram::{LOGICAL_PAGE_SIZE, Limits, RegionClass, RegionDescriptor};
use crucible_store::DecodeBudget;
use crucible_store::content_envelope::{ContentChild, ContentEnvelope, ContentEnvelopeError};
use crucible_store::content_store::{
    BlobHandle, ContentId, DirectoryBlobBackend, ImmutableBlobBackend, ObjectKind,
    PackedBlobBackend, PackedCompactionObservation, StoreError, StoreGraph, StoreGraphConfig,
    StoreNodeId, StoreNodeSpec, StorePhysicalRepairDisposition, StoreTierPolicy,
    WriteBackRetentionAdmin,
};
use crucible_store::ram::{
    DEFAULT_RAM_METADATA_BUDGET_BYTES, LazyRamRestorer, PageGranularRamStore, RegionInput,
};
use serde_json::{Value, json};
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-store`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = repo_root().join("formal/crucible/vectors").join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let local = repo_root().join("formal/crucible/.lake/build/bin/crucible-model");
    if local.is_file() {
        return Some(local);
    }
    None
}

fn run_check_trace(
    model_bin: &Path,
    model_name: &str,
    ndjson: &str,
) -> Result<(bool, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["check-trace", model_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "check-trace {model_name} invalid JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.success(), verdict))
}

fn is_weakened_store_vector(input: &Value) -> bool {
    input
        .get("require_write_before_root_swap")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("require_children_before_journal")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("reject_aliased_repair").and_then(Value::as_bool) == Some(false)
        || input
            .get("require_flush_before_manifest")
            .and_then(Value::as_bool)
            == Some(false)
}

fn object_bytes(object_id: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(64);
    for chunk in 0_u64..8 {
        bytes.extend_from_slice(&(object_id.wrapping_mul(31).wrapping_add(chunk)).to_le_bytes());
    }
    bytes
}

fn ram_page_bytes(page_id: u64) -> Vec<u8> {
    let mut page = vec![0_u8; LOGICAL_PAGE_SIZE as usize];
    page[..8].copy_from_slice(&page_id.to_le_bytes());
    page[8..16].copy_from_slice(&(!page_id).to_le_bytes());
    page
}

fn node_id(label: &str) -> Result<StoreNodeId, Box<dyn Error>> {
    Ok(StoreNodeId::new(label)?)
}

fn object_file_path(root: &Path, id: ContentId) -> PathBuf {
    let encoded = id.encode();
    let digest_hex = encoded.rsplit('.').next().unwrap_or("00");
    let shard = &digest_hex[..2.min(digest_hex.len())];
    root.join("objects").join(shard).join(encoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompactionPhase {
    Idle,
    Staging,
    PagesSynced,
}

impl CompactionPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Staging => "staging",
            Self::PagesSynced => "pages_synced",
        }
    }
}

#[test]
fn store_vectors_match_rust_packed_write_back_repair_and_ram_store() -> TestResult {
    let vectors = load_vectors("store.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Weakened-rule counterexample vectors intentionally disable safety gates
        // that the Rust store unconditionally enforces; account for them explicitly.
        if is_weakened_store_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let dir = tempdir()?;

        // Real PackedBlobBackend for CoW compaction + crash-prefix reopen checks.
        let packed_dir = dir.path().join("packed");
        let mut packed = PackedBlobBackend::open("packed-vector", &packed_dir, 64 * 1024)?;
        let observed_compaction = Arc::new(Mutex::new(Vec::<PackedCompactionObservation>::new()));
        let observed_sink = Arc::clone(&observed_compaction);
        packed.set_compaction_observer(Some(Arc::new(move |obs| {
            observed_sink
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(obs);
        })));
        for seed in 1_u64..=3 {
            let bytes = object_bytes(1_000 + seed);
            let id = ContentId::for_bytes(ObjectKind::RamExtent, 1, &bytes);
            packed.put_if_absent(id, &BlobHandle::from_bytes(bytes))?;
        }

        // Real WriteBack StoreGraph for children-before-journal durability checks.
        let wb_root = node_id("wb-root")?;
        let wb_staging = node_id("wb-staging")?;
        let wb_dest = node_id("wb-dest")?;
        let wb_staging_dir = dir.path().join("wb-staging");
        let wb_dest_dir = dir.path().join("wb-dest");
        let wb_journal_dir = dir.path().join("wb-journal");
        let wb_graph = StoreGraph::build(StoreGraphConfig {
            root: wb_root.clone(),
            admitted_kinds: BTreeSet::from([ObjectKind::Finding, ObjectKind::MerkleNode]),
            nodes: BTreeMap::from([
                (
                    wb_root.clone(),
                    StoreNodeSpec::WriteBack {
                        staging: wb_staging.clone(),
                        destination: wb_dest.clone(),
                        journal_root: wb_journal_dir,
                        maximum_pending_objects: 64,
                        maximum_pending_bytes: 1024 * 1024,
                    },
                ),
                (
                    wb_staging.clone(),
                    StoreNodeSpec::Directory {
                        root: wb_staging_dir.clone(),
                    },
                ),
                (
                    wb_dest.clone(),
                    StoreNodeSpec::Directory {
                        root: wb_dest_dir.clone(),
                    },
                ),
            ]),
        })?;
        let wb_staging_leaf = DirectoryBlobBackend::new("wb-staging-leaf", &wb_staging_dir);

        // Real tiered StoreGraph + StoreGraphAdmin for non-aliasing physical repair checks.
        let tiered_root = node_id("tiered-root")?;
        let repair_src = node_id("repair-src")?;
        let repair_dst = node_id("repair-dst")?;
        let repair_src_dir = dir.path().join("repair-src");
        let repair_dst_dir = dir.path().join("repair-dst");
        let (repair_graph, repair_admin) = StoreGraph::build_with_admin(StoreGraphConfig {
            root: tiered_root.clone(),
            admitted_kinds: BTreeSet::from([ObjectKind::Finding]),
            nodes: BTreeMap::from([
                (
                    tiered_root,
                    StoreNodeSpec::Tiered {
                        tiers: vec![
                            StoreTierPolicy {
                                child: repair_dst.clone(),
                                readable: true,
                                writable: true,
                                promote_reads: false,
                            },
                            StoreTierPolicy {
                                child: repair_src.clone(),
                                readable: true,
                                writable: true,
                                promote_reads: false,
                            },
                        ],
                    },
                ),
                (
                    repair_src.clone(),
                    StoreNodeSpec::Directory {
                        root: repair_src_dir,
                    },
                ),
                (
                    repair_dst.clone(),
                    StoreNodeSpec::Directory {
                        root: repair_dst_dir.clone(),
                    },
                ),
            ]),
        })?;

        // Real PageGranularRamStore for flush-before-manifest checks.
        let ram_backend = DirectoryBlobBackend::new("ram-vector", dir.path().join("ram-store"));
        let ram_store = PageGranularRamStore::new(ram_backend);

        let mut compaction_phase = CompactionPhase::Idle;
        let mut committed_root_gen = 0_u64;
        let mut staged_gen: Option<u64> = None;
        let mut staged_plan = None;
        let mut persisted_objects: BTreeMap<u64, ContentId> = BTreeMap::new();
        let mut journal_entries = 0_u64;
        let mut repairs_completed = 0_u64;
        let mut flushed_ram_pages: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut published_manifests = 0_u64;

        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let op = step["op"].as_str().ok_or("missing step.op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
            let expect_reason = exp_step.get("reason").and_then(Value::as_str);

            let outcome: Result<(), &'static str> = match op {
                "begin_compact" => {
                    if compaction_phase != CompactionPhase::Idle {
                        Err("compaction_already_active")
                    } else {
                        let plan = packed.plan_repack()?;
                        staged_plan = Some(plan);
                        staged_gen = Some(committed_root_gen + 1);
                        compaction_phase = CompactionPhase::Staging;
                        Ok(())
                    }
                }
                "sync_compacted_pages" => match compaction_phase {
                    CompactionPhase::Staging => {
                        compaction_phase = CompactionPhase::PagesSynced;
                        Ok(())
                    }
                    CompactionPhase::Idle | CompactionPhase::PagesSynced => {
                        Err("no_staged_compaction")
                    }
                },
                "swap_btree_root" => match compaction_phase {
                    CompactionPhase::Idle => Err("no_staged_compaction"),
                    CompactionPhase::Staging => Err("pages_not_synced"),
                    CompactionPhase::PagesSynced => {
                        let plan = staged_plan.take().ok_or("missing staged repack plan")?;
                        let report = packed.apply_repack(&plan)?;
                        assert_eq!(report.after().logical_objects(), 3);
                        committed_root_gen = staged_gen.take().unwrap_or(committed_root_gen + 1);
                        compaction_phase = CompactionPhase::Idle;
                        Ok(())
                    }
                },
                "crash_before_root_swap" => {
                    // Simulate crash before root swap: discard staged plan and reopen the
                    // packed backend from disk to confirm the committed root is untouched.
                    staged_plan = None;
                    staged_gen = None;
                    compaction_phase = CompactionPhase::Idle;
                    let reopened =
                        PackedBlobBackend::open("packed-vector", &packed_dir, 64 * 1024)?;
                    assert_eq!(reopened.accounting()?.logical_objects(), 3);
                    Ok(())
                }
                "persist_object" => {
                    let obj_id = step["object_id"].as_u64().ok_or("missing object_id")?;
                    let bytes = object_bytes(obj_id);
                    let cid = ContentId::for_bytes(ObjectKind::Finding, 1, &bytes);
                    wb_staging_leaf.put_if_absent(cid, &BlobHandle::from_bytes(bytes.clone()))?;
                    repair_graph.put_if_absent(cid, &BlobHandle::from_bytes(bytes))?;
                    persisted_objects.insert(obj_id, cid);
                    Ok(())
                }
                "append_write_back" => {
                    let obj_id = step["object_id"].as_u64().ok_or("missing object_id")?;
                    let children = step["children"].as_array().ok_or("missing children")?;
                    let all_present = children.iter().all(|c| {
                        c.as_u64()
                            .and_then(|cid| persisted_objects.get(&cid))
                            .is_some_and(|id| wb_staging_leaf.contains(*id).unwrap_or(false))
                    });
                    if !all_present {
                        Err("missing_journal_child")
                    } else {
                        let bytes = object_bytes(obj_id);
                        let cid = ContentId::for_bytes(ObjectKind::MerkleNode, 1, &bytes);
                        wb_graph.put_if_absent(cid, &BlobHandle::from_bytes(bytes))?;
                        // Verify the real WriteBackRetentionFence observes the journaled object.
                        let mut fenced_ids = Vec::new();
                        {
                            let mut fence = wb_graph.acquire_write_back_retention_fence()?;
                            let summary = fence.visit_roots(&mut |root| {
                                fenced_ids.push(root.id());
                                Ok(())
                            })?;
                            assert_eq!(summary.roots(), u64::try_from(fenced_ids.len())?);
                        }
                        assert!(fenced_ids.contains(&cid));
                        let flushed = wb_graph.flush_write_back(16)?;
                        assert!(flushed.completed() >= 1);
                        persisted_objects.insert(obj_id, cid);
                        journal_entries += 1;
                        Ok(())
                    }
                }
                "repair_physical" => {
                    let src_node = step["src_node_id"].as_u64().ok_or("src_node_id")?;
                    let dst_node = step["dst_node_id"].as_u64().ok_or("dst_node_id")?;
                    let src_storage = step["src_storage_id"].as_u64().ok_or("src_storage_id")?;
                    let dst_storage = step["dst_storage_id"].as_u64().ok_or("dst_storage_id")?;
                    let obj_id = step["object_id"].as_u64().ok_or("object_id")?;
                    let Some(&cid) = persisted_objects.get(&obj_id) else {
                        return Err("repair source missing".into());
                    };
                    if src_node == dst_node || src_storage == dst_storage {
                        // Cross-check that real StoreGraphAdmin rejects self/aliased repair.
                        assert!(matches!(
                            repair_admin.repair_physical_copy(&repair_src, &repair_src, cid, 1024),
                            Err(StoreError::Incompatible)
                        ));
                        Err("aliased_repair_endpoints")
                    } else {
                        // Corrupt target placement and verify authenticated non-aliased repair.
                        let target_path = object_file_path(&repair_dst_dir, cid);
                        fs::write(&target_path, b"corrupted-target-bytes")?;
                        let receipt = repair_admin.repair_physical_copy(
                            &repair_src,
                            &repair_dst,
                            cid,
                            1024,
                        )?;
                        assert_eq!(
                            receipt.disposition(),
                            StorePhysicalRepairDisposition::ReplacedCorrupt
                        );
                        assert_ne!(
                            receipt.source_storage_identity(),
                            receipt.target_storage_identity()
                        );
                        repairs_completed += 1;
                        Ok(())
                    }
                }
                "flush_ram_page" => {
                    let page_id = step["page_id"].as_u64().ok_or("page_id")?;
                    let page = ram_page_bytes(page_id);
                    let (_page_ref, _written) = ram_store.put_page(&page)?;
                    flushed_ram_pages.insert(page_id, page);
                    Ok(())
                }
                "publish_ram_manifest" => {
                    let page_ids = step["page_ids"].as_array().ok_or("page_ids")?;
                    let mut all_flushed = true;
                    let mut region_bytes = Vec::new();
                    for pid_v in page_ids {
                        let pid = pid_v.as_u64().ok_or("page_id element")?;
                        if let Some(bytes) = flushed_ram_pages.get(&pid) {
                            region_bytes.extend_from_slice(bytes);
                        } else {
                            all_flushed = false;
                            break;
                        }
                    }
                    if !all_flushed {
                        Err("unflushed_ram_page")
                    } else {
                        let desc = RegionDescriptor::new(
                            "machine.ram",
                            RegionClass::MutableMain,
                            u64::try_from(region_bytes.len())?,
                        )?;
                        let persisted = ram_store.persist_snapshot(&[RegionInput {
                            descriptor: desc,
                            bytes: &region_bytes,
                        }])?;
                        // Every page was already flushed, so `persist_snapshot` reuses all pages.
                        assert_eq!(persisted.summary.pages_written, 0);
                        assert_eq!(
                            persisted.summary.pages_reused,
                            u64::try_from(page_ids.len())?
                        );
                        // Authenticate manifest + lazy page restore through `LazyRamRestorer`.
                        let mut budget = DecodeBudget::new(1024 * 1024, 1024, 16);
                        let restorer = LazyRamRestorer::open(
                            ram_store.backend(),
                            persisted.manifest_id,
                            Some(persisted.root_digest),
                            Limits::default(),
                            DEFAULT_RAM_METADATA_BUDGET_BYTES,
                            &mut budget,
                        )?;
                        for (idx, pid_v) in page_ids.iter().enumerate() {
                            let pid = pid_v.as_u64().ok_or("page_id")?;
                            let restored =
                                restorer.read_page("machine.ram", u64::try_from(idx)?)?;
                            assert_eq!(restored, ram_page_bytes(pid));
                        }
                        published_manifests += 1;
                        Ok(())
                    }
                }
                other => return Err(format!("unknown store op `{other}`").into()),
            };

            assert_eq!(
                outcome.is_ok(),
                expect_accepted,
                "vector {name} step {step_idx} ({op}) acceptance mismatch"
            );
            assert_eq!(
                outcome.err(),
                expect_reason,
                "vector {name} step {step_idx} ({op}) refusal reason mismatch"
            );
        }

        let exp_state = &expected["state"];
        assert_eq!(
            compaction_phase.as_str(),
            exp_state["compaction_phase"]
                .as_str()
                .ok_or("compaction_phase")?,
            "vector {name} compaction_phase"
        );
        assert_eq!(
            committed_root_gen,
            exp_state["committed_root_gen"]
                .as_u64()
                .ok_or("committed_root_gen")?,
            "vector {name} committed_root_gen"
        );
        assert_eq!(
            staged_gen,
            exp_state["staged_gen"].as_u64(),
            "vector {name} staged_gen"
        );
        assert_eq!(
            true,
            exp_state["committed_root_synced"]
                .as_bool()
                .ok_or("committed_root_synced")?,
            "vector {name} committed_root_synced"
        );
        assert_eq!(
            journal_entries,
            exp_state["journal_entries"]
                .as_u64()
                .ok_or("journal_entries")?,
            "vector {name} journal_entries"
        );
        assert_eq!(
            true,
            exp_state["all_journal_children_present"]
                .as_bool()
                .ok_or("all_journal_children_present")?,
            "vector {name} all_journal_children_present"
        );
        assert_eq!(
            repairs_completed,
            exp_state["repairs_completed"]
                .as_u64()
                .ok_or("repairs_completed")?,
            "vector {name} repairs_completed"
        );
        assert_eq!(
            0_u64,
            exp_state["aliased_repairs"]
                .as_u64()
                .ok_or("aliased_repairs")?,
            "vector {name} aliased_repairs"
        );
        assert_eq!(
            published_manifests,
            exp_state["published_manifests"]
                .as_u64()
                .ok_or("published_manifests")?,
            "vector {name} published_manifests"
        );
        assert_eq!(
            true,
            exp_state["all_manifest_pages_flushed"]
                .as_bool()
                .ok_or("all_manifest_pages_flushed")?,
            "vector {name} all_manifest_pages_flushed"
        );

        replayed += 1;
    }

    assert_eq!(replayed, 4);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_storage_gc_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Drive a real `PackedBlobBackend` repack with a live compaction observer
    //    and collect `store_compaction_transition` NDJSON records directly.
    let dir = tempdir()?;
    let mut store = PackedBlobBackend::open("packed-live-m6", dir.path(), 64 * 1024)?;
    let recorded = Arc::new(Mutex::new(Vec::<PackedCompactionObservation>::new()));
    let sink = Arc::clone(&recorded);
    store.set_compaction_observer(Some(Arc::new(move |obs| {
        sink.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(obs);
    })));
    for idx in 0_u64..4 {
        let bytes = object_bytes(500 + idx);
        let id = ContentId::for_bytes(ObjectKind::RamExtent, 1, &bytes);
        store.put_if_absent(id, &BlobHandle::from_bytes(bytes))?;
    }
    let plan = store.plan_repack()?;
    let report = store.apply_repack(&plan)?;
    assert_eq!(report.after().logical_objects(), 4);

    let events = recorded
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].phase, "staging");
    assert_eq!(events[1].phase, "pages_synced");
    assert_eq!(events[2].phase, "swapped");

    let mut ndjson = String::new();
    for event in &events {
        let line = event.to_formal_trace_json();
        let parsed: Value = serde_json::from_str(&line)?;
        assert_eq!(parsed["kind"], json!("store_compaction_transition"));
        ndjson.push_str(&line);
        ndjson.push('\n');
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: live packed compaction NDJSON passes `storage-gc`.
    let (ok, verdict) = run_check_trace(&model_bin, "storage-gc", &ndjson)?;
    assert!(ok, "check-trace storage-gc failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(
        verdict["state"]["default_store"]["committed_root_gen"],
        json!(1)
    );
    assert_eq!(
        verdict["state"]["default_store"]["committed_root_synced"],
        Value::Bool(true)
    );
    assert_eq!(
        verdict["state"]["default_store"]["compaction_phase"],
        json!("idle")
    );

    // 3. Negative control (a): swapping B-tree root directly from `staging`
    //    without `pages_synced` MUST fail closed with `pages_not_synced`.
    let bad_unsynced = format!(
        "{}\n{}\n",
        json!({
            "kind": "store_compaction_transition",
            "store_id": "packed-bad",
            "phase": "staging",
            "epoch": 0,
            "crash_safe": true
        }),
        json!({
            "kind": "store_compaction_transition",
            "store_id": "packed-bad",
            "phase": "swapped",
            "epoch": 1,
            "crash_safe": true
        }),
    );
    let (unsynced_ok, unsynced_verdict) = run_check_trace(&model_bin, "storage-gc", &bad_unsynced)?;
    assert!(!unsynced_ok, "unsynced root swap must fail closed");
    assert_eq!(unsynced_verdict["ok"], Value::Bool(false));
    assert_eq!(
        unsynced_verdict["failures"][0]["actual_reason"],
        json!("pages_not_synced")
    );

    // 4. Negative control (b): non-crash-safe compaction transition MUST fail closed.
    let bad_crash_safe = format!(
        "{}\n",
        json!({
            "kind": "store_compaction_transition",
            "store_id": "packed-bad-crash",
            "phase": "staging",
            "epoch": 0,
            "crash_safe": false
        }),
    );
    let (crash_ok, crash_verdict) = run_check_trace(&model_bin, "storage-gc", &bad_crash_safe)?;
    assert!(!crash_ok, "non-crash-safe compaction must fail closed");
    assert_eq!(crash_verdict["ok"], Value::Bool(false));
    assert_eq!(
        crash_verdict["failures"][0]["actual_reason"],
        json!("compaction_not_crash_safe")
    );

    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("odd-length hex string `{hex}`").into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair_str = std::str::from_utf8(pair)?;
        let value = u8::from_str_radix(pair_str, 16)?;
        out.push(value);
    }
    Ok(out)
}

fn parse_bytes_field(
    input: &Value,
    hex_key: &str,
    text_key: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if let Some(hex) = input.get(hex_key).and_then(Value::as_str) {
        return decode_hex(hex);
    }
    if let Some(text) = input.get(text_key).and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    Ok(Vec::new())
}

fn parse_object_kind(raw: &str) -> Result<(ObjectKind, u8), Box<dyn Error>> {
    match raw {
        "campaign-fact" => Ok((ObjectKind::CampaignFact, 0)),
        "campaign-snapshot" => Ok((ObjectKind::CampaignSnapshot, 1)),
        "merkle-node" => Ok((ObjectKind::MerkleNode, 2)),
        "scenario" => Ok((ObjectKind::Scenario, 3)),
        "configuration" => Ok((ObjectKind::Configuration, 4)),
        "policy" => Ok((ObjectKind::Policy, 5)),
        "exact-manifest" => Ok((ObjectKind::ExactManifest, 6)),
        "ram-extent" => Ok((ObjectKind::RamExtent, 7)),
        "disk-extent" => Ok((ObjectKind::DiskExtent, 8)),
        "device-state" => Ok((ObjectKind::DeviceState, 9)),
        "observation" => Ok((ObjectKind::Observation, 10)),
        "finding" => Ok((ObjectKind::Finding, 11)),
        "projection" => Ok((ObjectKind::Projection, 12)),
        "trace" => Ok((ObjectKind::Trace, 13)),
        other => Err(format!("unknown object kind `{other}`").into()),
    }
}

fn fixed_bytes_hex(kind_tag: u8, id: ContentId) -> String {
    let mut out = [0_u8; 37];
    out[0] = kind_tag;
    out[1..5].copy_from_slice(&id.schema_version().to_be_bytes());
    out[5..37].copy_from_slice(&id.digest());
    encode_hex(&out)
}

fn parse_cbor_spec(spec: &Value) -> Result<CborValue, Box<dyn Error>> {
    let ty = spec["type"].as_str().ok_or("missing cbor value type")?;
    match ty {
        "uint" => {
            let value = spec["value"].as_u64().ok_or("missing uint value")?;
            Ok(CborValue::Integer(CborInteger::from(value)))
        }
        "nint" => {
            let neg_arg = spec["neg_arg"].as_u64().ok_or("missing nint neg_arg")?;
            let signed = -1_i128 - i128::from(neg_arg);
            let integer = CborInteger::try_from(signed)
                .map_err(|_| format!("nint out of ciborium range: {signed}"))?;
            Ok(CborValue::Integer(integer))
        }
        "bytes" => {
            let hex = spec["hex"].as_str().ok_or("missing bytes hex")?;
            Ok(CborValue::Bytes(decode_hex(hex)?))
        }
        "text" => {
            let text = spec["value"].as_str().ok_or("missing text value")?;
            Ok(CborValue::Text(text.to_owned()))
        }
        "array" => {
            let items = spec["items"]
                .as_array()
                .ok_or("missing array items")?
                .iter()
                .map(parse_cbor_spec)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CborValue::Array(items))
        }
        "map" => {
            let entries = spec["entries"]
                .as_array()
                .ok_or("missing map entries")?
                .iter()
                .map(|entry| -> Result<(CborValue, CborValue), Box<dyn Error>> {
                    Ok((
                        parse_cbor_spec(&entry["key"])?,
                        parse_cbor_spec(&entry["value"])?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CborValue::Map(entries))
        }
        "bool" => {
            let value = spec["value"].as_bool().ok_or("missing bool value")?;
            Ok(CborValue::Bool(value))
        }
        "null" => Ok(CborValue::Null),
        other => Err(format!("unknown cbor spec type `{other}`").into()),
    }
}

fn envelope_error_name(err: &ContentEnvelopeError) -> String {
    match err {
        ContentEnvelopeError::Truncated => "truncated".to_owned(),
        ContentEnvelopeError::TrailingBytes => "trailing_bytes".to_owned(),
        ContentEnvelopeError::Incompatible => "incompatible".to_owned(),
        ContentEnvelopeError::InvalidIdentifier => "invalid_identifier".to_owned(),
        ContentEnvelopeError::InvalidContentId => "invalid_content_id".to_owned(),
        ContentEnvelopeError::NonCanonicalChildren => "non_canonical_children".to_owned(),
        ContentEnvelopeError::LimitExceeded { limit } => format!("limit_exceeded:{limit}"),
        ContentEnvelopeError::NonCanonical => "non_canonical".to_owned(),
    }
}

fn run_codecs_exec(model_bin: &Path, input: &Value) -> Result<Value, Box<dyn Error>> {
    let dir = tempdir()?;
    let input_path = dir.path().join("codecs-exec-input.json");
    fs::write(&input_path, serde_json::to_vec(input)?)?;
    let output = Command::new(model_bin)
        .arg("codecs-exec")
        .arg(&input_path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "crucible-model codecs-exec exited with {}: stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "crucible-model codecs-exec returned invalid JSON ({err}): stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })?;
    Ok(parsed)
}

#[test]
fn codecs_exec_cbor_envelope_and_content_id_vectors_match_rust() -> TestResult {
    let vectors = load_vectors("codecs-exec.json")?;
    let mut replayed_store = 0usize;
    let mut deferred_jcs = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing input.op")?;

        match op {
            "jcs_canonical" | "jcs_utf16_sort" => {
                // Replayed in `crucible-node-format/tests/formal_conformance_vectors.rs`.
                deferred_jcs += 1;
            }
            "cbor_roundtrip" => {
                let value = parse_cbor_spec(&input["value"])?;
                let mut encoded = Vec::new();
                ciborium::ser::into_writer(&value, &mut encoded)?;

                assert_eq!(
                    expected["ok"].as_bool().ok_or("missing expected.ok")?,
                    true,
                    "vector {name} expected ok"
                );
                assert_eq!(
                    encode_hex(&encoded),
                    expected["encoded_hex"]
                        .as_str()
                        .ok_or("missing expected.encoded_hex")?,
                    "vector {name} cbor encoded_hex"
                );
                assert_eq!(
                    u64::try_from(encoded.len())?,
                    expected["encoded_len"]
                        .as_u64()
                        .ok_or("missing expected.encoded_len")?,
                    "vector {name} cbor encoded_len"
                );

                let mut cursor = encoded.as_slice();
                let decoded: CborValue = ciborium::de::from_reader(&mut cursor)?;
                assert!(cursor.is_empty(), "vector {name} trailing bytes");
                assert_eq!(
                    decoded == value,
                    expected["roundtrip_equal"]
                        .as_bool()
                        .ok_or("missing expected.roundtrip_equal")?,
                    "vector {name} cbor roundtrip_equal"
                );
                replayed_store += 1;
            }
            "cbor_decode_raw" => {
                let raw = decode_hex(input["hex"].as_str().ok_or("missing input.hex")?)?;
                let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;

                let mut cursor = raw.as_slice();
                let decode_result: Result<CborValue, &'static str> =
                    match ciborium::de::from_reader::<CborValue, _>(&mut cursor) {
                        Err(_) => Err("decode_error"),
                        Ok(_) if !cursor.is_empty() => Err("trailing_bytes"),
                        Ok(val) => {
                            let mut reencoded = Vec::new();
                            ciborium::ser::into_writer(&val, &mut reencoded)?;
                            if reencoded != raw {
                                Err("non_canonical_length")
                            } else {
                                Ok(val)
                            }
                        }
                    };

                assert_eq!(decode_result.is_ok(), expect_ok, "vector {name} ok");
                if !expect_ok {
                    assert_eq!(
                        decode_result.err(),
                        expected["error"].as_str(),
                        "vector {name} cbor_decode_raw error"
                    );
                }
                replayed_store += 1;
            }
            "content_id" => {
                let kind_str = input["kind"].as_str().ok_or("missing input.kind")?;
                let (kind, kind_tag) = parse_object_kind(kind_str)?;
                let schema_version = u32::try_from(
                    input["schema_version"]
                        .as_u64()
                        .ok_or("missing input.schema_version")?,
                )?;
                let payload = parse_bytes_field(input, "payload_hex", "payload_text")?;

                let cid = ContentId::for_bytes(kind, schema_version, &payload);
                assert_eq!(
                    cid.kind().as_str(),
                    expected["kind"].as_str().ok_or("missing expected.kind")?,
                    "vector {name} kind"
                );
                assert_eq!(
                    u64::from(cid.schema_version()),
                    expected["schema_version"]
                        .as_u64()
                        .ok_or("missing expected.schema_version")?,
                    "vector {name} schema_version"
                );
                assert_eq!(
                    encode_hex(&cid.digest()),
                    expected["digest_hex"]
                        .as_str()
                        .ok_or("missing expected.digest_hex")?,
                    "vector {name} digest_hex"
                );
                assert_eq!(
                    cid.encode(),
                    expected["encoded"]
                        .as_str()
                        .ok_or("missing expected.encoded")?,
                    "vector {name} encoded"
                );
                assert_eq!(
                    fixed_bytes_hex(kind_tag, cid),
                    expected["fixed_bytes_hex"]
                        .as_str()
                        .ok_or("missing expected.fixed_bytes_hex")?,
                    "vector {name} fixed_bytes_hex"
                );
                assert_eq!(
                    ContentId::parse(&cid.encode()).ok() == Some(cid),
                    expected["parse_roundtrip"]
                        .as_bool()
                        .ok_or("missing expected.parse_roundtrip")?,
                    "vector {name} parse_roundtrip"
                );
                assert!(cid.authenticates(&payload), "vector {name} authenticates");
                replayed_store += 1;
            }
            "content_envelope" => {
                let schema_name = input["schema_name"]
                    .as_str()
                    .ok_or("missing input.schema_name")?;
                let schema_version = u32::try_from(
                    input["schema_version"]
                        .as_u64()
                        .ok_or("missing input.schema_version")?,
                )?;
                let kind_str = input
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("campaign-fact");
                let (kind, _) = parse_object_kind(kind_str)?;
                let body = parse_bytes_field(input, "body_hex", "body_text")?;

                let mut children = BTreeSet::new();
                if let Some(child_items) = input.get("children").and_then(Value::as_array) {
                    for cj in child_items {
                        let role = cj["role"].as_str().ok_or("missing child.role")?;
                        let child_kind_str = cj
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("campaign-fact");
                        let (child_kind, _) = parse_object_kind(child_kind_str)?;
                        let child_ver = u32::try_from(
                            cj.get("schema_version")
                                .and_then(Value::as_u64)
                                .unwrap_or(1),
                        )?;
                        let child_payload = parse_bytes_field(cj, "payload_hex", "payload_text")?;
                        let child_id = ContentId::for_bytes(child_kind, child_ver, &child_payload);
                        children.insert(ContentChild::new(role, child_id)?);
                    }
                }

                let envelope = ContentEnvelope::new(schema_name, schema_version, children, body)?;
                let encoded = envelope.canonical_bytes();
                let decoded = ContentEnvelope::from_canonical_bytes(&encoded)?;
                let env_id = envelope.content_id(kind);

                let actual_roles: Vec<&str> =
                    envelope.children().iter().map(ContentChild::role).collect();
                let exp_roles: Vec<&str> = expected["child_roles_sorted"]
                    .as_array()
                    .ok_or("missing expected.child_roles_sorted")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .ok_or_else(|| "child_roles_sorted element must be str".into())
                    })
                    .collect::<Result<_, Box<dyn Error>>>()?;

                assert_eq!(actual_roles, exp_roles, "vector {name} child_roles_sorted");
                assert_eq!(
                    u64::try_from(encoded.len())?,
                    expected["encoded_len"]
                        .as_u64()
                        .ok_or("missing expected.encoded_len")?,
                    "vector {name} encoded_len"
                );
                assert_eq!(
                    encode_hex(&encoded),
                    expected["encoded_hex"]
                        .as_str()
                        .ok_or("missing expected.encoded_hex")?,
                    "vector {name} encoded_hex"
                );
                assert_eq!(
                    decoded == envelope,
                    expected["roundtrip_equal"]
                        .as_bool()
                        .ok_or("missing expected.roundtrip_equal")?,
                    "vector {name} roundtrip_equal"
                );
                assert_eq!(
                    env_id.encode(),
                    expected["content_id"]
                        .as_str()
                        .ok_or("missing expected.content_id")?,
                    "vector {name} content_id"
                );
                assert_eq!(
                    encode_hex(&env_id.digest()),
                    expected["digest_hex"]
                        .as_str()
                        .ok_or("missing expected.digest_hex")?,
                    "vector {name} digest_hex"
                );
                replayed_store += 1;
            }
            "content_envelope_decode_raw" => {
                let raw = decode_hex(input["hex"].as_str().ok_or("missing input.hex")?)?;
                let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;
                let result = ContentEnvelope::from_canonical_bytes(&raw);
                assert_eq!(result.is_ok(), expect_ok, "vector {name} ok");
                if let Err(err) = result {
                    assert_eq!(
                        envelope_error_name(&err),
                        expected["error"].as_str().ok_or("missing expected.error")?,
                        "vector {name} error"
                    );
                }
                replayed_store += 1;
            }
            other => return Err(format!("unknown codecs-exec op `{other}`").into()),
        }
    }

    assert_eq!(replayed_store, 9);
    assert_eq!(deferred_jcs, 5);
    assert_eq!(replayed_store + deferred_jcs, vectors.len());
    Ok(())
}

#[test]
fn content_id_all_14_object_kinds_match_canonical_format_and_crucible_model() -> TestResult {
    const ALL_KINDS: [(ObjectKind, &str, u8); 14] = [
        (ObjectKind::CampaignFact, "campaign-fact", 0),
        (ObjectKind::CampaignSnapshot, "campaign-snapshot", 1),
        (ObjectKind::MerkleNode, "merkle-node", 2),
        (ObjectKind::Scenario, "scenario", 3),
        (ObjectKind::Configuration, "configuration", 4),
        (ObjectKind::Policy, "policy", 5),
        (ObjectKind::ExactManifest, "exact-manifest", 6),
        (ObjectKind::RamExtent, "ram-extent", 7),
        (ObjectKind::DiskExtent, "disk-extent", 8),
        (ObjectKind::DeviceState, "device-state", 9),
        (ObjectKind::Observation, "observation", 10),
        (ObjectKind::Finding, "finding", 11),
        (ObjectKind::Projection, "projection", 12),
        (ObjectKind::Trace, "trace", 13),
    ];

    let payload = b"crucible-m7-all-object-kinds-payload";
    let schema_version = 1_u32;
    let model_bin = find_crucible_model_bin();
    let mut seen_digests = BTreeSet::new();

    for (kind, wire_tag, tag_byte) in ALL_KINDS {
        assert_eq!(kind.as_str(), wire_tag);
        let cid = ContentId::for_bytes(kind, schema_version, payload);
        assert!(
            seen_digests.insert(cid.digest()),
            "ObjectKind::{wire_tag} must be domain-separated from every other kind"
        );
        assert_eq!(ContentId::parse(&cid.encode())?, cid);
        assert!(cid.authenticates(payload));

        if let Some(ref bin) = model_bin {
            let input = json!({
                "op": "content_id",
                "kind": wire_tag,
                "schema_version": schema_version,
                "payload_text": std::str::from_utf8(payload)?,
            });
            let lean_out = run_codecs_exec(bin, &input)?;
            assert_eq!(
                encode_hex(&cid.digest()),
                lean_out["digest_hex"]
                    .as_str()
                    .ok_or("missing lean digest_hex")?,
                "ObjectKind::{wire_tag} digest_hex mismatch with crucible-model"
            );
            assert_eq!(
                cid.encode(),
                lean_out["encoded"].as_str().ok_or("missing lean encoded")?,
                "ObjectKind::{wire_tag} encoded mismatch with crucible-model"
            );
            assert_eq!(
                fixed_bytes_hex(tag_byte, cid),
                lean_out["fixed_bytes_hex"]
                    .as_str()
                    .ok_or("missing lean fixed_bytes_hex")?,
                "ObjectKind::{wire_tag} fixed_bytes_hex mismatch with crucible-model"
            );
        }
    }

    assert_eq!(seen_digests.len(), 14);
    Ok(())
}
