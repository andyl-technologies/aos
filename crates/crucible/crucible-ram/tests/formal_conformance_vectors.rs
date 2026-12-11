//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/ram-tracker.json` against the Rust `crucible-ram`
//! `DirtyTracker` (4-consumer `PageVersion` receipt fencing and fork incarnation
//! isolation) and opaque `RegionTree` Merkle hydration implementations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crucible_ram::{
    Consumer, DirtyCapture, DirtyTracker, LOGICAL_PAGE_SIZE, Limits, MetadataBudget,
    PageCoordinate, PageDigest, RamError, RamSnapshot, RegionClass, RegionDescriptor, RegionTree,
    Scope, Topology, TrackingIncarnation, TrackingLimits,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-ram`.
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

fn incarnation_from_u64(id: u64) -> TrackingIncarnation {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&id.to_le_bytes());
    TrackingIncarnation::new(bytes)
}

fn parse_consumer(raw: &str) -> Result<Consumer, Box<dyn Error>> {
    match raw {
        "fingerprint" => Ok(Consumer::Fingerprint),
        "checkpoint" => Ok(Consumer::Checkpoint),
        "paging" => Ok(Consumer::Paging),
        "transfer" => Ok(Consumer::Transfer),
        other => Err(format!("unknown ram consumer `{other}`").into()),
    }
}

fn consumer_tag(consumer: Consumer) -> &'static str {
    match consumer {
        Consumer::Fingerprint => "fingerprint",
        Consumer::Checkpoint => "checkpoint",
        Consumer::Paging => "paging",
        Consumer::Transfer => "transfer",
    }
}

fn path_bits_to_page_index(bits: &[Value]) -> Result<u64, Box<dyn Error>> {
    let mut index = 0_u64;
    for bit in bits {
        index <<= 1;
        match bit.as_str() {
            Some("left" | "L" | "0") => {}
            Some("right" | "R" | "1") => index |= 1,
            other => return Err(format!("unknown merkle path bit {other:?}").into()),
        }
    }
    Ok(index)
}

fn page_digest_for_tag(tag: u64) -> Result<PageDigest, Box<dyn Error>> {
    let mut page = [0_u8; LOGICAL_PAGE_SIZE as usize];
    page[..8].copy_from_slice(&tag.to_le_bytes());
    Ok(PageDigest::hash(&page)?)
}

fn replay_merkle_hydration(name: &str, input: &Value, expected: &Value) -> TestResult {
    let ops = input["ops"].as_array().ok_or("missing input.ops")?;
    let queries = input["queries"].as_array().ok_or("missing input.queries")?;
    let exp_queries = expected["queries"]
        .as_array()
        .ok_or("missing expected.queries")?;
    assert_eq!(queries.len(), exp_queries.len(), "vector {name} query len");

    // Collect every source digest referenced by `hydrate` steps so we can build an
    // authentic immutable source `RamSnapshot` + `RootRecord` whose proofs verify
    // cleanly against `RegionTree::hydrated`.
    let mut source_tags: BTreeMap<u64, u64> = BTreeMap::new();
    let mut depth = 0usize;
    for op in ops {
        let path = op["path"].as_array().ok_or("missing op.path")?;
        depth = depth.max(path.len());
        if op["op"].as_str() == Some("hydrate") {
            let page_idx = path_bits_to_page_index(path)?;
            let src_tag = op["source_digest"]
                .as_u64()
                .ok_or("missing op.source_digest")?;
            source_tags.insert(page_idx, src_tag);
        }
    }
    let page_count = 1_u64 << depth;
    let logical_length = page_count * u64::from(LOGICAL_PAGE_SIZE);
    let budget = MetadataBudget::new(1024 * 1024);

    let mut source_pages = Vec::with_capacity(usize::try_from(page_count)?);
    let mut tag_by_digest: BTreeMap<PageDigest, u64> = BTreeMap::new();
    for page_idx in 0..page_count {
        let tag = source_tags
            .get(&page_idx)
            .copied()
            .unwrap_or(10_000 + page_idx);
        let digest = page_digest_for_tag(tag)?;
        tag_by_digest.insert(digest, tag);
        source_pages.push(digest);
    }

    let topology = Topology::new(
        vec![RegionDescriptor::new(
            "machine.ram",
            RegionClass::MutableMain,
            logical_length,
        )?],
        Limits::default(),
    )?;
    let source_tree = RegionTree::from_page_digests(logical_length, &source_pages, &budget)?;
    let source_snapshot = RamSnapshot::new(topology, vec![source_tree.clone()], &budget)?;
    let source_record = source_snapshot.root_record(Scope::Exact)?;
    let expected_source_root = source_record.digest();

    // Start from a completely opaque commitment to the immutable source region.
    let mut tree = RegionTree::from_region_digest(logical_length, source_tree.digest(), &budget)?;

    for op in ops {
        let op_name = op["op"].as_str().ok_or("missing op name")?;
        let path = op["path"].as_array().ok_or("missing op.path")?;
        let page_idx = path_bits_to_page_index(path)?;
        let proof = source_tree.proof("machine.ram", page_idx)?;

        match op_name {
            "update" => {
                let tag = op["digest"].as_u64().ok_or("missing update digest")?;
                let digest = page_digest_for_tag(tag)?;
                tag_by_digest.insert(digest, tag);
                // Updating an opaque leaf in `RegionTree` requires hydrating its
                // source path first so siblings stay authenticated.
                if matches!(tree.page_digest(page_idx), Err(RamError::MissingProof)) {
                    tree = tree.hydrated(&proof, &source_record, expected_source_root)?;
                }
                tree = tree.updated(&[(page_idx, digest)])?;
            }
            "hydrate" => {
                tree = tree.hydrated(&proof, &source_record, expected_source_root)?;
            }
            other => return Err(format!("unknown merkle op `{other}`").into()),
        }
    }

    for (q, exp_q) in queries.iter().zip(exp_queries) {
        let path = q["path"].as_array().ok_or("missing query path")?;
        assert_eq!(
            q["path"], exp_q["path"],
            "vector {name} query path mismatch"
        );
        let page_idx = path_bits_to_page_index(path)?;

        let actual_tag = match tree.page_digest(page_idx) {
            Ok(digest) => Some(
                *tag_by_digest
                    .get(&digest)
                    .ok_or("digest not in reverse tag map")?,
            ),
            Err(RamError::MissingProof) => None,
            Err(err) => return Err(format!("unexpected page_digest error: {err}").into()),
        };
        let expected_tag = exp_q["digest"].as_u64();
        assert_eq!(
            actual_tag, expected_tag,
            "vector {name} merkle query at page {page_idx}"
        );
    }

    Ok(())
}

#[test]
fn ram_tracker_vectors_match_rust_dirty_tracker_and_merkle_tree() -> TestResult {
    let vectors = load_vectors("ram-tracker.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input.get("check_incarnation").and_then(Value::as_bool) == Some(false) {
            skipped_counterexamples += 1;
            continue;
        }

        if input.get("mode").and_then(Value::as_str) == Some("merkle_hydration") {
            replay_merkle_hydration(name, input, expected)?;
            replayed += 1;
            continue;
        }

        let page_count = input.get("page_count").and_then(Value::as_u64).unwrap_or(4);
        let init_inc = input
            .get("incarnation")
            .and_then(Value::as_u64)
            .unwrap_or(1);

        let budget = MetadataBudget::new(1024 * 1024);
        let topology = Topology::new(
            vec![RegionDescriptor::new(
                "machine.ram",
                RegionClass::MutableMain,
                page_count * u64::from(LOGICAL_PAGE_SIZE),
            )?],
            Limits::default(),
        )?;
        let mut tracker = DirtyTracker::new(
            topology,
            incarnation_from_u64(init_inc),
            TrackingLimits::default(),
            &budget,
        )?;
        let mut current_inc = init_inc;
        let mut receipts: BTreeMap<(u64, u8, u64), DirtyCapture> = BTreeMap::new();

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
                "mark_dirty" => {
                    let page_index = step["page_index"].as_u64().ok_or("page_index")?;
                    match tracker.mark_page(PageCoordinate {
                        region_index: 0,
                        page_index,
                    }) {
                        Ok(()) => Ok(()),
                        Err(RamError::OutOfRange) => Err("out_of_range"),
                        Err(err) => return Err(format!("unexpected mark_page error: {err}").into()),
                    }
                }
                "capture" => {
                    let consumer = parse_consumer(step["consumer"].as_str().ok_or("consumer")?)?;
                    let capture = tracker.capture(consumer)?;
                    assert_eq!(capture.incarnation(), incarnation_from_u64(current_inc));
                    assert_eq!(capture.consumer(), consumer);
                    receipts.insert((current_inc, consumer as u8, capture.sequence()), capture);
                    Ok(())
                }
                "acknowledge" => {
                    let inc = step["incarnation"].as_u64().ok_or("incarnation")?;
                    let consumer = parse_consumer(step["consumer"].as_str().ok_or("consumer")?)?;
                    let seq = step["seq"].as_u64().ok_or("seq")?;
                    let entries = step["entries"].as_array().ok_or("entries")?;

                    let receipt = receipts
                        .get(&(inc, consumer as u8, seq))
                        .ok_or_else(|| format!("missing captured receipt ({inc}, {seq})"))?;
                    // Cross-check that the captured Rust `DirtyCapture` entries match
                    // the Lean model's `(page_index, version)` pairs verbatim.
                    let expected_pairs: Vec<(u64, u64)> = entries
                        .iter()
                        .map(|e| -> Result<(u64, u64), Box<dyn Error>> {
                            Ok((
                                e["page_index"].as_u64().ok_or("entry.page_index")?,
                                e["version"].as_u64().ok_or("entry.version")?,
                            ))
                        })
                        .collect::<Result<_, _>>()?;
                    let actual_pairs: Vec<(u64, u64)> = receipt
                        .entries()
                        .iter()
                        .map(|(coord, ver)| (coord.page_index, ver.get()))
                        .collect();
                    if inc == current_inc {
                        assert_eq!(
                            actual_pairs, expected_pairs,
                            "vector {name} step {step_idx} receipt entries"
                        );
                    }

                    match tracker.acknowledge(receipt) {
                        Ok(()) => Ok(()),
                        Err(RamError::StaleReceipt) => Err("stale_receipt"),
                        Err(err) => {
                            return Err(format!("unexpected acknowledge error: {err}").into());
                        }
                    }
                }
                "fork_tracker" => {
                    let new_inc = step["new_incarnation"].as_u64().ok_or("new_incarnation")?;
                    match tracker.fork(incarnation_from_u64(new_inc)) {
                        Ok(child) => {
                            tracker = child;
                            current_inc = new_inc;
                            Ok(())
                        }
                        Err(RamError::StaleReceipt) => Err("reused_incarnation"),
                        Err(err) => return Err(format!("unexpected fork error: {err}").into()),
                    }
                }
                other => return Err(format!("unknown ram-tracker op `{other}`").into()),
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
            current_inc,
            exp_state["incarnation"].as_u64().ok_or("incarnation")?,
            "vector {name} incarnation"
        );
        assert_eq!(
            tracker.incarnation(),
            incarnation_from_u64(current_inc),
            "vector {name} tracker incarnation"
        );
        assert_eq!(
            0_u64,
            exp_state["stale_accepted"]
                .as_u64()
                .ok_or("stale_accepted")?,
            "vector {name} stale_accepted"
        );

        // Inspect all 4 independent consumers by capturing each on a clean snapshot
        // so we assert every page's exact pending bit and version.
        let mut pending_by_consumer: BTreeMap<&'static str, BTreeSet<u64>> = BTreeMap::new();
        for consumer in [
            Consumer::Fingerprint,
            Consumer::Checkpoint,
            Consumer::Paging,
            Consumer::Transfer,
        ] {
            let cap = tracker.capture(consumer)?;
            assert_eq!(cap.entries().len(), tracker.pending_pages(consumer));
            let set: BTreeSet<u64> = cap.entries().iter().map(|(c, _)| c.page_index).collect();
            pending_by_consumer.insert(consumer_tag(consumer), set);
        }

        let exp_pages = exp_state["pages"].as_array().ok_or("expected pages")?;
        assert_eq!(exp_pages.len(), usize::try_from(page_count)?);
        for (idx, exp_page) in exp_pages.iter().enumerate() {
            let page_idx = u64::try_from(idx)?;
            let coord = PageCoordinate {
                region_index: 0,
                page_index: page_idx,
            };
            assert_eq!(
                tracker.page_version(coord)?.get(),
                exp_page["version"].as_u64().ok_or("page.version")?,
                "vector {name} page {page_idx} version"
            );
            for consumer in [
                Consumer::Fingerprint,
                Consumer::Checkpoint,
                Consumer::Paging,
                Consumer::Transfer,
            ] {
                let tag = consumer_tag(consumer);
                let is_pending = pending_by_consumer
                    .get(tag)
                    .is_some_and(|set| set.contains(&page_idx));
                assert_eq!(
                    is_pending,
                    exp_page[tag].as_bool().ok_or("page consumer flag")?,
                    "vector {name} page {page_idx} consumer {tag}"
                );
            }
        }

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}
