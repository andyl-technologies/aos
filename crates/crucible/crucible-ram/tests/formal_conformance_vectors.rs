//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/ram-tracker.json` and
//! `formal/crucible/vectors/ram-merkle-exec.json` against the Rust `crucible-ram`
//! `DirtyTracker` (4-consumer `PageVersion` receipt fencing and fork incarnation
//! isolation), opaque `RegionTree` Merkle hydration, `PageDigest`, `RegionTree`,
//! `TopologyDigest`, and scoped `RamRootDigest` implementations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crucible_ram::{
    Consumer, DirtyCapture, DirtyTracker, LOGICAL_PAGE_SIZE, Limits, MetadataBudget,
    PageCoordinate, PageDigest, RamError, RamRootDigest, RamSnapshot, RegionClass,
    RegionDescriptor, RegionTree, Scope, Topology, TopologyDigest, TrackingIncarnation,
    TrackingLimits, empty_leaf_digest, inner_digest, leaf_digest, region_tree_digest,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

fn vectors_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRUCIBLE_VECTORS_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() {
            return candidate;
        }
    }

    let runfiles = PathBuf::from("formal/crucible/vectors");
    if runfiles.is_dir() {
        return runfiles;
    }

    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        return Path::new(manifest).join("../../../formal/crucible/vectors");
    }

    runfiles
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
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
    if let Some(zero_len) = input.get("zero_len").and_then(Value::as_u64) {
        return Ok(vec![0_u8; usize::try_from(zero_len)?]);
    }
    Ok(Vec::new())
}

fn parse_region_class(raw: &str) -> Result<RegionClass, Box<dyn Error>> {
    match raw {
        "mutable_main" => Ok(RegionClass::MutableMain),
        "mutable_device" => Ok(RegionClass::MutableDevice),
        "immutable_image" => Ok(RegionClass::ImmutableImage),
        "continuation_private" => Ok(RegionClass::ContinuationPrivate),
        other => Err(format!("unknown region class `{other}`").into()),
    }
}

fn ram_error_name(err: &RamError) -> &'static str {
    match err {
        RamError::InvalidLength => "invalid_length",
        RamError::OutOfRange => "out_of_range",
        RamError::InvalidRegionId => "invalid_region_id",
        RamError::InvalidOrder => "invalid_order",
        RamError::ResourceLimit => "resource_limit",
        RamError::Overflow => "overflow",
        RamError::InvalidEncoding => "invalid_encoding",
        _ => "other",
    }
}

#[test]
fn ram_merkle_exec_vectors_match_rust_digests_trees_and_scoped_roots() -> TestResult {
    let vectors = load_vectors("ram-merkle-exec.json")?;
    let budget = MetadataBudget::new(4 * 1024 * 1024);
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing input.op")?;
        let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;

        match op {
            "page_and_node_digests" => {
                let page_bytes = parse_bytes_field(input, "page_hex", "page_text")?;
                let height =
                    u32::try_from(input.get("height").and_then(Value::as_u64).unwrap_or(1))?;

                match PageDigest::hash(&page_bytes) {
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpectedly failed: {err}");
                        assert_eq!(
                            ram_error_name(&err),
                            expected["error"].as_str().ok_or("missing expected.error")?,
                            "vector {name} error"
                        );
                    }
                    Ok(page_digest) => {
                        let leaf = leaf_digest(page_digest);
                        let empty_leaf = empty_leaf_digest();
                        let inner = inner_digest(height, leaf, empty_leaf);
                        match inner {
                            Err(err) => {
                                assert!(!expect_ok, "vector {name} inner_digest failed: {err}");
                                assert_eq!(
                                    ram_error_name(&err),
                                    expected["error"].as_str().ok_or("missing expected.error")?,
                                    "vector {name} inner error"
                                );
                            }
                            Ok(inner_node) => {
                                assert!(expect_ok, "vector {name} expected failure");
                                assert_eq!(
                                    u64::try_from(page_bytes.len())?,
                                    expected["page_len"]
                                        .as_u64()
                                        .ok_or("missing expected.page_len")?,
                                    "vector {name} page_len"
                                );
                                assert_eq!(
                                    page_digest.to_string(),
                                    expected["page_digest_hex"]
                                        .as_str()
                                        .ok_or("missing expected.page_digest_hex")?,
                                    "vector {name} page_digest_hex"
                                );
                                assert_eq!(
                                    leaf.to_string(),
                                    expected["leaf_digest_hex"]
                                        .as_str()
                                        .ok_or("missing expected.leaf_digest_hex")?,
                                    "vector {name} leaf_digest_hex"
                                );
                                assert_eq!(
                                    empty_leaf.to_string(),
                                    expected["empty_leaf_digest_hex"]
                                        .as_str()
                                        .ok_or("missing expected.empty_leaf_digest_hex")?,
                                    "vector {name} empty_leaf_digest_hex"
                                );
                                assert_eq!(
                                    inner_node.to_string(),
                                    expected["inner_digest_hex"]
                                        .as_str()
                                        .ok_or("missing expected.inner_digest_hex")?,
                                    "vector {name} inner_digest_hex"
                                );
                            }
                        }
                    }
                }
            }
            "region_tree_zeroed" => {
                let logical_length = input["logical_length"]
                    .as_u64()
                    .ok_or("missing input.logical_length")?;
                let tree = RegionTree::zeroed(logical_length, &budget)?;
                assert!(expect_ok, "vector {name} expected ok");

                let root_node = tree
                    .node_digest()
                    .ok_or("zeroed RegionTree must have a materialized root node")?;
                assert_eq!(
                    tree.geometry().logical_length(),
                    expected["logical_length"]
                        .as_u64()
                        .ok_or("missing expected.logical_length")?,
                    "vector {name} logical_length"
                );
                assert_eq!(
                    tree.geometry().page_count(),
                    expected["page_count"]
                        .as_u64()
                        .ok_or("missing expected.page_count")?,
                    "vector {name} page_count"
                );
                assert_eq!(
                    u64::from(tree.geometry().height()),
                    expected["height"]
                        .as_u64()
                        .ok_or("missing expected.height")?,
                    "vector {name} height"
                );
                assert_eq!(
                    root_node.to_string(),
                    expected["root_node_hex"]
                        .as_str()
                        .ok_or("missing expected.root_node_hex")?,
                    "vector {name} root_node_hex"
                );
                assert_eq!(
                    tree.digest().to_string(),
                    expected["region_tree_digest_hex"]
                        .as_str()
                        .ok_or("missing expected.region_tree_digest_hex")?,
                    "vector {name} region_tree_digest_hex"
                );
                assert_eq!(
                    region_tree_digest(tree.geometry(), root_node),
                    tree.digest(),
                    "vector {name} region_tree_digest helper matches tree.digest()"
                );
            }
            "region_tree_pages" => {
                let logical_length = input["logical_length"]
                    .as_u64()
                    .ok_or("missing input.logical_length")?;
                let page_items = input["pages"].as_array().ok_or("missing input.pages")?;
                let mut page_digests = Vec::with_capacity(page_items.len());
                for pj in page_items {
                    let bytes = parse_bytes_field(pj, "hex", "text")?;
                    page_digests.push(PageDigest::hash(&bytes)?);
                }

                let tree = RegionTree::from_page_digests(logical_length, &page_digests, &budget)?;
                assert!(expect_ok, "vector {name} expected ok");

                let actual_page_hexes: Vec<String> =
                    page_digests.iter().map(ToString::to_string).collect();
                let exp_page_hexes: Vec<String> = expected["page_digests_hex"]
                    .as_array()
                    .ok_or("missing expected.page_digests_hex")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| "page_digests_hex element must be string".into())
                    })
                    .collect::<Result<_, Box<dyn Error>>>()?;
                assert_eq!(
                    actual_page_hexes, exp_page_hexes,
                    "vector {name} page digests"
                );

                let root_node = tree
                    .node_digest()
                    .ok_or("from_page_digests RegionTree must have a materialized root node")?;
                assert_eq!(
                    tree.geometry().logical_length(),
                    expected["logical_length"]
                        .as_u64()
                        .ok_or("missing expected.logical_length")?,
                    "vector {name} logical_length"
                );
                assert_eq!(
                    tree.geometry().page_count(),
                    expected["page_count"]
                        .as_u64()
                        .ok_or("missing expected.page_count")?,
                    "vector {name} page_count"
                );
                assert_eq!(
                    u64::from(tree.geometry().height()),
                    expected["height"]
                        .as_u64()
                        .ok_or("missing expected.height")?,
                    "vector {name} height"
                );
                assert_eq!(
                    root_node.to_string(),
                    expected["root_node_hex"]
                        .as_str()
                        .ok_or("missing expected.root_node_hex")?,
                    "vector {name} root_node_hex"
                );
                assert_eq!(
                    tree.digest().to_string(),
                    expected["region_tree_digest_hex"]
                        .as_str()
                        .ok_or("missing expected.region_tree_digest_hex")?,
                    "vector {name} region_tree_digest_hex"
                );
            }
            "topology_and_roots" => {
                let region_items = input["regions"].as_array().ok_or("missing input.regions")?;
                let mut descriptors = Vec::with_capacity(region_items.len());
                let mut trees_by_id: BTreeMap<String, RegionTree> = BTreeMap::new();

                for rj in region_items {
                    let id = rj["id"].as_str().ok_or("missing region id")?;
                    let class =
                        parse_region_class(rj["class"].as_str().ok_or("missing region class")?)?;
                    let len = rj["logical_length"]
                        .as_u64()
                        .ok_or("missing region logical_length")?;
                    descriptors.push(RegionDescriptor::new(id, class, len)?);

                    let tree = if let Some(pages) = rj.get("pages").and_then(Value::as_array) {
                        let mut pds = Vec::with_capacity(pages.len());
                        for pj in pages {
                            let bs = parse_bytes_field(pj, "hex", "text")?;
                            pds.push(PageDigest::hash(&bs)?);
                        }
                        RegionTree::from_page_digests(len, &pds, &budget)?
                    } else {
                        RegionTree::zeroed(len, &budget)?
                    };
                    trees_by_id.insert(id.to_owned(), tree);
                }

                let topology = Topology::new(descriptors, Limits::default())?;
                assert!(expect_ok, "vector {name} expected ok");

                let actual_sorted_ids: Vec<&str> = topology
                    .regions()
                    .iter()
                    .map(RegionDescriptor::id)
                    .collect();
                let exp_sorted_ids: Vec<&str> = expected["sorted_region_ids"]
                    .as_array()
                    .ok_or("missing expected.sorted_region_ids")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .ok_or_else(|| "sorted_region_ids element must be string".into())
                    })
                    .collect::<Result<_, Box<dyn Error>>>()?;
                assert_eq!(
                    actual_sorted_ids, exp_sorted_ids,
                    "vector {name} sorted_region_ids"
                );
                assert_eq!(
                    topology.total_logical_bytes(),
                    expected["total_logical_bytes"]
                        .as_u64()
                        .ok_or("missing expected.total_logical_bytes")?,
                    "vector {name} total_logical_bytes"
                );

                let topology_digest: TopologyDigest = topology.digest();
                assert_eq!(
                    topology_digest.to_string(),
                    expected["topology_digest_hex"]
                        .as_str()
                        .ok_or("missing expected.topology_digest_hex")?,
                    "vector {name} topology_digest_hex"
                );

                let mut ordered_trees = Vec::with_capacity(topology.regions().len());
                let exp_region_digests = expected["region_tree_digests"]
                    .as_array()
                    .ok_or("missing expected.region_tree_digests")?;
                assert_eq!(topology.regions().len(), exp_region_digests.len());

                for (region, exp_entry) in topology.regions().iter().zip(exp_region_digests) {
                    let tree = trees_by_id
                        .remove(region.id())
                        .ok_or_else(|| format!("missing tree for region `{}`", region.id()))?;
                    assert_eq!(
                        region.id(),
                        exp_entry["id"].as_str().ok_or("missing region digest id")?,
                        "vector {name} region_tree_digests id"
                    );
                    assert_eq!(
                        tree.digest().to_string(),
                        exp_entry["digest_hex"]
                            .as_str()
                            .ok_or("missing region digest_hex")?,
                        "vector {name} region `{}` digest_hex",
                        region.id()
                    );
                    ordered_trees.push(tree);
                }

                let snapshot = RamSnapshot::new(topology, ordered_trees, &budget)?;
                let exec_root: RamRootDigest = snapshot.scoped_root(Scope::Execution)?;
                let exact_root: RamRootDigest = snapshot.scoped_root(Scope::Exact)?;
                let lifecycle_root: RamRootDigest = snapshot.scoped_root(Scope::Lifecycle)?;

                assert_eq!(
                    exec_root.to_string(),
                    expected["ram_root_execution_hex"]
                        .as_str()
                        .ok_or("missing expected.ram_root_execution_hex")?,
                    "vector {name} ram_root_execution_hex"
                );
                assert_eq!(
                    exact_root.to_string(),
                    expected["ram_root_exact_hex"]
                        .as_str()
                        .ok_or("missing expected.ram_root_exact_hex")?,
                    "vector {name} ram_root_exact_hex"
                );
                assert_eq!(
                    lifecycle_root.to_string(),
                    expected["ram_root_lifecycle_hex"]
                        .as_str()
                        .ok_or("missing expected.ram_root_lifecycle_hex")?,
                    "vector {name} ram_root_lifecycle_hex"
                );
            }
            other => return Err(format!("unknown ram-merkle-exec op `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 7);
    assert_eq!(replayed, vectors.len());
    Ok(())
}
