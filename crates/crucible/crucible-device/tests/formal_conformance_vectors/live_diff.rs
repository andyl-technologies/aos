//! Fresh multi-step live differential transcripts executed through BOTH Rust
//! `crucible-device` and the Lean `crucible-model device-exec` binary.

use std::path::Path;

use serde_json::{Value, json};

use super::block_exec::replay_block_exec;
use super::netlink_exec::replay_netlink_exec;
use super::ninep_exec::replay_ninep_exec;
use super::support::{TestResult, run_crucible_model_command};

/// Runs the complete live differential corpus for NetLink, Block, and Ninep
/// against `model_bin` (`crucible-model device-exec`).
pub fn run_live_differential_corpus(model_bin: &Path) -> TestResult {
    let netlink_cases: Vec<(&str, Value)> = vec![
        (
            "live_netlink_rng_corruption_bandwidth_and_clamp",
            json!({
                "op": "netlink_exec",
                "src_node": 9,
                "base_latency_ticks": 1200,
                "floor_ticks": 250,
                "root_seed": 0x5EED_CAFE_1234_u64,
                "rng_domain": "crucible.decision-rng.link-stream.v1",
                "rng_name": "vm0->vm1",
                "faults": {
                    "added_latency_ticks": 300,
                    "jitter_window_ticks": 250,
                    "reorder_window_ticks": 600,
                    "bandwidth_bits_per_sec": [8_000_000, 12_000_000],
                    "loss": {"numerator": 1, "denominator": 5},
                    "additional_loss": [{"numerator": 1, "denominator": 7}],
                    "duplicate": {"numerator": 1, "denominator": 2},
                    "duplicate_gap_ticks": 175,
                    "corrupt": {"numerator": 2, "denominator": 3},
                    "corruption_strategies": [
                        {"kind": "bit_flip", "max_bits": 3},
                        {"kind": "field_mutation"},
                        {"kind": "truncation", "max_bytes": 3}
                    ]
                },
                "steps": [
                    {"op": "emit_from_rng", "emit_icount": 100, "frame_id": 1, "payload_hex": "0102030405060708090a"},
                    {"op": "emit_with_event_rng", "emit_icount": 120, "frame_id": 2, "payload_text": "hello-crucible-link", "direction": 0, "producer_sequence": 0},
                    {"op": "emit_with_event_rng", "emit_icount": 140, "frame_id": 3, "payload_text": "reverse-direction-pkt", "direction": 1, "producer_sequence": 0},
                    {"op": "emit_from_rng", "emit_icount": 160, "frame_id": 4, "payload_hex": "ffeeddccbbaa9988", "resolved_effects": {"latency_delta_ticks": -100, "additional_delay_ticks": 40, "duplicate_gaps_ticks": [90]}},
                    {"op": "deliver_due", "limit": 10_000_000},
                    {"op": "deliver_due", "limit": 9_999_999},
                    {"op": "emit_from_rng", "emit_icount": 100, "frame_id": 5, "payload_text": "past-fail", "policy": "fail_loud"},
                    {"op": "emit_from_rng", "emit_icount": 100, "frame_id": 6, "payload_text": "past-clamp", "policy": "clamp_to_future"},
                    {"op": "set_faults", "faults": {"added_latency_ticks": 50, "partitioned": true}},
                    {"op": "emit", "emit_icount": 20_000_000, "frame_id": 7, "payload_text": "partitioned-drop"},
                    {"op": "drop_inflight"}
                ]
            }),
        ),
        (
            "live_netlink_subfloor_rejected",
            json!({
                "op": "netlink_exec",
                "src_node": 1,
                "base_latency_ticks": 50,
                "floor_ticks": 100,
                "steps": []
            }),
        ),
        (
            "live_netlink_non_byte_aligned_serialization",
            json!({
                "op": "netlink_exec",
                "src_node": 2,
                "base_latency_ticks": 500,
                "floor_ticks": 100,
                "faults": {"bandwidth_bits_per_sec": [777_777, 1_500_000]},
                "steps": [
                    {"op": "serialization_delay", "len_bytes": 1500, "bits_per_sec": 777_777},
                    {"op": "serialization_delay", "len_bytes": 64, "bits_per_sec": 0},
                    {"op": "emit", "emit_icount": 250, "frame_id": 1, "payload_text": "exact-u128-shaping"},
                    {"op": "deliver_due", "limit": 500_000_000}
                ]
            }),
        ),
        (
            "live_netlink_fifo_tx_free_at_large_then_small",
            json!({
                "op": "netlink_exec",
                "src_node": 3,
                "base_latency_ticks": 1000,
                "floor_ticks": 1000,
                "faults": {"bandwidth_bits_per_sec": [30_000_000, 10_000_000]},
                "steps": [
                    {"op": "emit", "emit_icount": 0, "frame_id": 1, "payload_hex": "aa".repeat(1500)},
                    {"op": "emit", "emit_icount": 1, "frame_id": 2, "payload_hex": "bb".repeat(64)},
                    {"op": "deliver_due", "limit": 2_000_000_000}
                ]
            }),
        ),
    ];

    for (label, input) in &netlink_cases {
        let model_output = run_crucible_model_command(model_bin, "device-exec", input)?;
        replay_netlink_exec(label, input, &model_output)?;
    }

    let block_cases: Vec<(&str, Value)> = vec![
        (
            "live_block_volatile_lru_protected_and_discard",
            json!({
                "op": "block_exec",
                "zero_len": 8192,
                "durability_config": {
                    "length_bytes": 8192,
                    "atomic_write_bytes": 512,
                    "maximum_request_bytes": 4096,
                    "discard_granularity_bytes": 512,
                    "discard_semantics": "undefined_keyed",
                    "volatile_cache_bytes": 2048,
                    "cache_entries": 4,
                    "controller_buffer_bytes": 1024,
                    "controller_entries": 2,
                    "retained_versions": 4,
                    "completion_durability": "volatile_cache_accepted"
                },
                "steps": [
                    {"op": "write", "request_id": 1, "offset": 0, "data_hex": "00112233445566778899aabbccddeeff"},
                    {"op": "flush", "request_id": 2},
                    {
                        "op": "write",
                        "request_id": 3,
                        "offset": 4096,
                        "data_text": "protected-volatile-page",
                        "directive": {
                            "cache_policy": {
                                "capacity_bytes": 2048,
                                "eviction": "lru",
                                "dirty_eviction": {"kind": "persist"},
                                "power_loss_protected": true
                            }
                        }
                    },
                    {"op": "write", "request_id": 4, "offset": 4608, "data_text": "unprotected-volatile"},
                    {"op": "read", "request_id": 5, "offset": 4096, "count": 23, "directive": {"read_transforms": [{"kind": "xor", "offset": 0, "mask_hex": "ff00ff"}]}},
                    {"op": "lose_volatile", "include_protected": false},
                    {"op": "read", "request_id": 6, "offset": 4096, "count": 23},
                    {"op": "read", "request_id": 7, "offset": 4608, "count": 20},
                    {"op": "lose_volatile", "include_protected": true},
                    {"op": "read", "request_id": 8, "offset": 4096, "count": 16},
                    {"op": "discard", "request_id": 9, "offset": 512, "count": 512},
                    {"op": "flush", "request_id": 10},
                    {"op": "read", "request_id": 11, "offset": 512, "count": 32},
                    {"op": "write", "request_id": 12, "offset": 1024, "data_hex": "deadbeefcafebabe", "directive": {"write_disposition": {"kind": "misdirected", "destination_offset": 2048}}},
                    {"op": "flush", "request_id": 13},
                    {"op": "read", "request_id": 14, "offset": 2048, "count": 8},
                    {
                        "op": "read",
                        "request_id": 15,
                        "offset": 0,
                        "count": 16,
                        "directive": {
                            "execution_ticks": 5000,
                            "media_rules": [
                                {
                                    "contributor_hex": "11",
                                    "start": 0,
                                    "length": 512,
                                    "state": "poisoned",
                                    "operations": ["read"]
                                },
                                {
                                    "contributor_hex": "12",
                                    "start": 0,
                                    "length": 512,
                                    "state": "latent",
                                    "operations": ["read"],
                                    "count_threshold": 2,
                                    "time_threshold_nanos": 5
                                }
                            ]
                        }
                    },
                    {
                        "op": "service_admit",
                        "sequence": 1,
                        "operation": "write",
                        "bytes": 4096,
                        "admitted_ticks": 1000,
                        "rules": [{
                            "contributor_hex": "22",
                            "bytes_per_sec": 1_000_000_000,
                            "iops": 500_000,
                            "queue_depth": 4,
                            "discipline": "strict_priority",
                            "classes": [
                                {"class_id_hex": "01", "operations": ["read"], "priority": 0, "weight": 1},
                                {"class_id_hex": "02", "operations": ["write"], "priority": 2, "weight": 1}
                            ]
                        }]
                    },
                    {
                        "op": "service_admit",
                        "sequence": 2,
                        "operation": "read",
                        "bytes": 1024,
                        "admitted_ticks": 1000,
                        "rules": [{
                            "contributor_hex": "22",
                            "bytes_per_sec": 1_000_000_000,
                            "iops": 500_000,
                            "queue_depth": 4,
                            "discipline": "strict_priority",
                            "classes": [
                                {"class_id_hex": "01", "operations": ["read"], "priority": 0, "weight": 1},
                                {"class_id_hex": "02", "operations": ["write"], "priority": 2, "weight": 1}
                            ]
                        }]
                    },
                    {"op": "service_advance", "now_ticks": 10_000_000}
                ]
            }),
        ),
        (
            "live_block_controller_buffer_flush_lie_and_torn_lost",
            json!({
                "op": "block_exec",
                "zero_len": 4096,
                "durability_config": {
                    "length_bytes": 4096,
                    "atomic_write_bytes": 4,
                    "maximum_request_bytes": 4096,
                    "discard_granularity_bytes": 512,
                    "discard_semantics": "reads_old_data",
                    "controller_buffer_bytes": 512,
                    "controller_entries": 16,
                    "retained_versions": 4,
                    "completion_durability": "controller_accepted"
                },
                "steps": [
                    {"op": "write", "request_id": 1, "offset": 0, "data_hex": "1111111122222222"},
                    {"op": "flush", "request_id": 2, "directive": {"flush_disposition": {"kind": "lie"}}},
                    {"op": "flush", "request_id": 3, "directive": {"flush_disposition": {"kind": "error", "code": "io_error"}}},
                    {"op": "lose_controller", "sequences": [1]},
                    {"op": "flush", "request_id": 4},
                    {"op": "read", "request_id": 5, "offset": 0, "count": 8},
                    {"op": "write", "request_id": 6, "offset": 16, "data_hex": "aaaaaaaabbbbbbbb", "directive": {"write_disposition": {"kind": "lost"}}},
                    {"op": "read", "request_id": 7, "offset": 16, "count": 8, "directive": {"read_transforms": [{"kind": "replace", "replacement_hex": "0102030405060708"}]}},
                    {"op": "discard", "request_id": 8, "offset": 0, "count": 512},
                    {"op": "read", "request_id": 9, "offset": 0, "count": 8}
                ]
            }),
        ),
    ];

    for (label, input) in &block_cases {
        let model_output = run_crucible_model_command(model_bin, "device-exec", input)?;
        replay_block_exec(label, input, &model_output)?;
    }

    let ninep_cases: Vec<(&str, Value)> = vec![
        (
            "live_ninep_protocol_directives_and_visibility_overlay",
            json!({
                "op": "ninep_exec",
                "tree": {
                    "kind": "directory",
                    "entries": [
                        {
                            "kind": "directory",
                            "name": "app",
                            "entries": [
                                {"kind": "file", "name": "config.toml", "data_text": "mode = \"deterministic\"\n"},
                                {"kind": "symlink", "name": "current", "target": "config.toml"}
                            ]
                        },
                        {"kind": "file", "name": "README", "data_text": "crucible-9p-live"}
                    ]
                },
                "steps": [
                    {"op": "qid_path", "components": ["app", "config.toml"]},
                    {"op": "version", "tag": 65535, "msize": 8192, "version": "9P2000.L"},
                    {"op": "attach", "tag": 1, "fid": 0},
                    {"op": "readdir", "tag": 2, "fid": 0, "offset": 0, "count": 1024},
                    {"op": "readdir", "tag": 3, "fid": 0, "offset": 2, "count": 1024},
                    {"op": "walk", "tag": 4, "fid": 0, "newfid": 1, "wnames": ["app", "config.toml"]},
                    {"op": "walk", "tag": 5, "fid": 1, "newfid": 3, "wnames": ["..", "current"]},
                    {"op": "walk", "tag": 6, "fid": 0, "newfid": 4, "wnames": ["app", "missing"]},
                    {"op": "getattr", "tag": 7, "fid": 1, "request_mask": 2047},
                    {"op": "lopen", "tag": 8, "fid": 1, "flags": 0},
                    {"op": "read", "tag": 9, "fid": 1, "offset": 0, "count": 64},
                    {"op": "read", "tag": 10, "fid": 1, "offset": 0, "count": 64, "directive": {"kind": "stale", "path": "/app/config.toml", "version": 1, "data_text": "stale-config"}},
                    {"op": "read", "tag": 11, "fid": 1, "offset": 0, "count": 64, "directive": {"kind": "errno", "code": 5}},
                    {"op": "readlink", "tag": 12, "fid": 3},
                    {"op": "write", "tag": 13, "fid": 1, "offset": 0, "data_text": "deny"},
                    {"op": "commit_visibility", "update_id_hex": "aa", "path": "/app/config.toml", "version": 2, "data_text": "v2", "scope": "global", "release_kind": "at_ticks", "release_ticks": 100},
                    {"op": "commit_visibility", "update_id_hex": "bb", "path": "/app/config.toml", "version": 3, "data_text": "v3-lagged", "scope": "global", "release_kind": "at_nanos", "release_nanos": 1, "atomic_metadata_and_data": false, "data_lag_nanos": 2},
                    {"op": "advance_visibility", "session": 1, "now_tick": 1500},
                    {"op": "lookup_visibility", "session": 1, "path": "/app/config.toml"},
                    {"op": "read", "tag": 14, "fid": 1, "offset": 0, "count": 64},
                    {"op": "advance_visibility", "session": 1, "now_tick": 5000},
                    {"op": "compact_visibility"},
                    {"op": "lookup_visibility", "session": 1, "path": "/app/config.toml"},
                    {"op": "read", "tag": 15, "fid": 1, "offset": 0, "count": 64},
                    {"op": "clunk", "tag": 16, "fid": 3},
                    {"op": "statfs", "tag": 17, "fid": 0}
                ]
            }),
        ),
        (
            "live_ninep_visibility_on_event_and_multi_session",
            json!({
                "op": "ninep_exec",
                "tree": {
                    "kind": "directory",
                    "entries": [
                        {"kind": "file", "name": "state", "data_text": "init"}
                    ]
                },
                "steps": [
                    {
                        "op": "commit_visibility",
                        "update_id_text": "ev-1",
                        "path": "/state",
                        "version": 1,
                        "data_text": "event-released",
                        "scope": "per_session",
                        "release_kind": "on_event",
                        "release_event_hex": "deadbeef"
                    },
                    {"op": "advance_visibility", "session": 0, "now_tick": 100, "observed_events": []},
                    {"op": "lookup_visibility", "session": 0, "path": "/state"},
                    {"op": "advance_visibility", "session": 0, "now_tick": 500, "observed_events": [{"event_id_hex": "deadbeef", "tick": 400}]},
                    {"op": "lookup_visibility", "session": 0, "path": "/state"},
                    {"op": "set_session_epoch", "session_epoch": 2},
                    {"op": "advance_visibility", "session": 2, "now_tick": 500, "observed_events": []},
                    {"op": "lookup_visibility", "session": 2, "path": "/state"},
                    {"op": "compact_visibility"},
                    {"op": "advance_visibility", "session": 2, "now_tick": 600, "observed_events": [{"event_id_hex": "deadbeef", "tick": 400}]},
                    {"op": "compact_visibility"},
                    {"op": "lookup_visibility", "session": 0, "path": "/state"},
                    {"op": "lookup_visibility", "session": 2, "path": "/state"}
                ]
            }),
        ),
    ];

    for (label, input) in &ninep_cases {
        let model_output = run_crucible_model_command(model_bin, "device-exec", input)?;
        replay_ninep_exec(label, input, &model_output)?;
    }

    Ok(())
}
