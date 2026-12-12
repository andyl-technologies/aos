//! 100% Terrane formal-specification conformance completeness gate.
//!
//! Verifies that:
//! 1. The union of suites tested across `pr3_vectors.rs` .. `pr10_vectors.rs`
//!    and `catalog_vectors.rs` equals 100% of `modelCommands` (all 65/65
//!    commands) declared in `formal/terrane/vectors/programs/table.expected.json`,
//!    with zero missing suites and zero unknown or duplicate suites.
//! 2. Every directory under `formal/terrane/vectors/` is accounted for
//!    (`65` model suites + `programs` = `66` directories).
//! 3. Every `*.input.json` under `formal/terrane/vectors/*/` has an exact
//!    matching `*.expected.json` (and vice versa), confirming all `861` model
//!    vectors plus `programs/table` (`862` total) are present and covered.

use std::collections::BTreeSet;
use std::fs;

use terrane_conformance::{discover_vectors, load_program_table, vectors_root};

const PR3_SUITES: &[&str] = &[
    "blake3",
    "sha256",
    "cbor",
    "ident",
    "gear",
    "chunk",
    "content",
    "shape",
    "diff",
    "merge",
    "mergebase",
    "blame",
    "refs",
];

const PR4_SUITES: &[&str] = &[
    "manifest",
    "node",
    "treeid",
    "commit",
    "keys",
    "records",
    "pack",
    "packindex",
];

const PR5_SUITES: &[&str] = &[
    "pattern",
    "authorize",
    "token",
    "domains",
    "trust",
    "trustview",
    "route",
    "status",
    "gateway",
    "edge",
];

const PR6_SUITES: &[&str] = &["store", "tiers", "publish", "collect"];

const PR7_SUITES: &[&str] = &["seal", "cache", "evict", "reclaim", "recover"];

const PR8_SUITES: &[&str] = &[
    "index",
    "view",
    "composefs",
    "overlay",
    "mount",
    "realize",
    "fuse",
];

const PR9_SUITES: &[&str] = &[
    "nar",
    "nixbase32",
    "storepath",
    "narinfo",
    "nixcache",
    "reapi",
    "oci",
    "actions",
    "retention",
];

const PR10_SUITES: &[&str] = &["cli", "config", "procedure", "checkout", "shards"];

const CATALOG_SUITES: &[&str] = &["wal", "multimap", "provenance", "catalog"];

#[test]
fn completeness_gate_covers_100_percent_of_model_commands_and_vectors() {
    let root = vectors_root();
    let table = match load_program_table(&root) {
        Ok(table) => table,
        Err(err) => panic!("failed to load programs/table.expected.json: {err}"),
    };

    // Build the exact union of suites tested across all conformance test targets
    // and assert no duplicates.
    let mut tested_suites: BTreeSet<String> = BTreeSet::new();
    for group in [
        PR3_SUITES,
        PR4_SUITES,
        PR5_SUITES,
        PR6_SUITES,
        PR7_SUITES,
        PR8_SUITES,
        PR9_SUITES,
        PR10_SUITES,
        CATALOG_SUITES,
    ] {
        for &suite in group {
            assert!(
                tested_suites.insert(suite.to_owned()),
                "duplicate suite `{suite}` across conformance test files"
            );
        }
    }

    // All modelCommands in table.expected.json (every command except `programs`).
    let model_commands: BTreeSet<String> = table
        .commands
        .iter()
        .filter(|cmd| cmd.as_str() != "programs")
        .cloned()
        .collect();
    assert_eq!(
        model_commands.len(),
        65,
        "expected 65 modelCommands in table.expected.json"
    );

    let missing: Vec<&String> = model_commands.difference(&tested_suites).collect();
    let unknown: Vec<&String> = tested_suites.difference(&model_commands).collect();
    assert!(
        missing.is_empty(),
        "missing conformance suites from conformance runners: {missing:?}"
    );
    assert!(
        unknown.is_empty(),
        "unknown conformance suites not in table.expected.json: {unknown:?}"
    );
    assert_eq!(tested_suites.len(), 65);

    // Verify every program's declared vector list is a subset of tested_suites.
    for program in &table.programs {
        for suite in &program.vectors {
            assert!(
                tested_suites.contains(suite),
                "program `{}` requires untested vector suite `{suite}`",
                program.name
            );
        }
    }

    // Enumerate every subdirectory under formal/terrane/vectors/ and verify
    // every *.input.json has a matching *.expected.json (and vice versa).
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) => panic!("failed to read vectors root {}: {err}", root.display()),
    };

    let mut discovered_dirs: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        let Ok(entry) = entry else {
            panic!("failed to read directory entry under {}", root.display());
        };
        if entry.path().is_dir()
            && let Some(name) = entry.file_name().to_str()
        {
            discovered_dirs.insert(name.to_owned());
        }
    }

    let expected_dirs: BTreeSet<String> = table.commands.iter().cloned().collect();
    assert_eq!(
        discovered_dirs.len(),
        66,
        "expected 66 directories (65 model suites + programs)"
    );
    assert_eq!(
        discovered_dirs, expected_dirs,
        "vector directories on disk must equal table.expected.json commands"
    );

    let mut model_vector_count = 0usize;
    let mut total_vector_count = 0usize;
    for dir_name in &discovered_dirs {
        let pairs = match discover_vectors(&root, dir_name) {
            Ok(pairs) => pairs,
            Err(err) => panic!("vector pairing check failed for `{dir_name}`: {err}"),
        };
        total_vector_count += pairs.len();
        if dir_name != "programs" {
            model_vector_count += pairs.len();
        }
    }

    assert_eq!(
        model_vector_count, 861,
        "expected 861/861 model vectors across 65 suites"
    );
    assert_eq!(
        total_vector_count, 862,
        "expected 862/862 total vectors (861 model + programs/table)"
    );
}
