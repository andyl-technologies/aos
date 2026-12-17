//! Bit-exact `netlink_exec` conformance replayer against Rust [`NetLink`].

use std::error::Error;

use crucible_determinism::DECISION_RNG_NAME_HASH_DOMAIN;
use crucible_device::{
    Delivery, DeviceError, DeviceRng, Frame, FrameDraws, LinkCorruptionStrategy, LinkFaults,
    LinkFrameDrawKey, NetLink, PastDeliveryPolicy, Probability, ResolvedNetworkFrameEffects,
};
use serde_json::{Value, json};

use super::support::{
    TestResult, array_field, bool_field, encode_hex, opt_obj, parse_bytes_opt, u8_field, u32_field,
    u64_field,
};

fn parse_probability(obj: &Value) -> Probability {
    Probability::new(
        u64_field(obj, "numerator", 0),
        u64_field(obj, "denominator", 1),
    )
}

fn parse_corruption_strategy(obj: &Value) -> Result<LinkCorruptionStrategy, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing corruption strategy kind")?;
    match kind {
        "bit_flip" => Ok(LinkCorruptionStrategy::BitFlip {
            max_bits: u32_field(obj, "max_bits", 1)?,
        }),
        "field_mutation" => Ok(LinkCorruptionStrategy::FieldMutation),
        "truncation" => Ok(LinkCorruptionStrategy::Truncation {
            max_bytes: u64_field(obj, "max_bytes", 1),
        }),
        other => Err(format!("unknown corruption strategy `{other}`").into()),
    }
}

fn parse_link_faults(obj: &Value) -> Result<LinkFaults, Box<dyn Error>> {
    let bandwidth_bits_per_sec = array_field(obj, "bandwidth_bits_per_sec")
        .iter()
        .map(|v| v.as_u64().ok_or("bandwidth_bits_per_sec entry must be u64"))
        .collect::<Result<Vec<_>, _>>()?;
    let additional_loss = array_field(obj, "additional_loss")
        .iter()
        .map(parse_probability)
        .collect();
    let corruption_strategies = array_field(obj, "corruption_strategies")
        .iter()
        .map(parse_corruption_strategy)
        .collect::<Result<Vec<_>, _>>()?;
    let loss = opt_obj(obj, "loss").map_or(Probability::NEVER, parse_probability);
    let duplicate = opt_obj(obj, "duplicate").map_or(Probability::NEVER, parse_probability);
    let corrupt = opt_obj(obj, "corrupt").map_or(Probability::NEVER, parse_probability);

    Ok(LinkFaults {
        partitioned: bool_field(obj, "partitioned", false),
        added_latency_ticks: u64_field(obj, "added_latency_ticks", 0),
        jitter_window_ticks: u64_field(obj, "jitter_window_ticks", 0),
        reorder_window_ticks: u64_field(obj, "reorder_window_ticks", 0),
        bandwidth_bits_per_sec,
        loss,
        additional_loss,
        duplicate,
        duplicate_gap_ticks: u64_field(obj, "duplicate_gap_ticks", 0),
        corrupt,
        corruption_strategies,
    })
}

fn parse_past_policy(raw: &str) -> Result<PastDeliveryPolicy, Box<dyn Error>> {
    match raw {
        "fail_loud" => Ok(PastDeliveryPolicy::FailLoud),
        "clamp_to_future" => Ok(PastDeliveryPolicy::ClampToFuture),
        other => Err(format!("unknown past_delivery_policy `{other}`").into()),
    }
}

fn parse_frame_draws(obj: &Value) -> Result<FrameDraws, Box<dyn Error>> {
    let additional_loss = array_field(obj, "additional_loss")
        .iter()
        .map(|v| v.as_u64().ok_or("additional_loss draw must be u64"))
        .collect::<Result<Vec<_>, _>>()?;
    let corruption_selectors = array_field(obj, "corruption_selectors")
        .iter()
        .map(|v| v.as_u64().ok_or("corruption_selector draw must be u64"))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(FrameDraws {
        jitter: u64_field(obj, "jitter", 0),
        reorder: u64_field(obj, "reorder", 0),
        loss: u64_field(obj, "loss", 0),
        additional_loss,
        duplicate: u64_field(obj, "duplicate", 0),
        corrupt: u64_field(obj, "corrupt", 0),
        corruption_selectors,
    })
}

fn parse_resolved_effects(obj: &Value) -> Result<ResolvedNetworkFrameEffects, Box<dyn Error>> {
    let mut effects = ResolvedNetworkFrameEffects::default();
    if let Some(delta) = obj.get("latency_delta_ticks").and_then(Value::as_i64)
        && delta != 0
    {
        effects.add_latency_delta(delta)?;
    }
    let additional_delay = u64_field(obj, "additional_delay_ticks", 0);
    if additional_delay != 0 {
        effects.add_delay(additional_delay)?;
    }
    if let Some(cap) = obj
        .get("serialization_rate_cap_bps")
        .and_then(Value::as_u64)
    {
        effects.constrain_rate(cap)?;
    }
    if bool_field(obj, "serialization_accounted", false) {
        effects.mark_serialization_accounted();
    }
    if bool_field(obj, "drop", false) {
        effects.mark_drop();
    }
    for gap in array_field(obj, "duplicate_gaps_ticks") {
        let gap_ticks = gap
            .as_u64()
            .ok_or("duplicate_gaps_ticks entry must be u64")?;
        effects.add_duplicate_gap(gap_ticks)?;
    }
    Ok(effects)
}

fn parse_frame(step: &Value) -> Result<Frame, Box<dyn Error>> {
    let payload = parse_bytes_opt(step, "payload_hex", "payload_text")?;
    let emit_icount = u64_field(step, "emit_icount", 0);
    let frame_id = u32_field(step, "frame_id", 0)?;
    let frame = Frame::new(emit_icount, frame_id, payload);
    match opt_obj(step, "resolved_effects") {
        Some(effects_json) => {
            Ok(frame.with_resolved_effects(parse_resolved_effects(effects_json)?))
        }
        None => Ok(frame),
    }
}

fn delivery_json(delivery: &Delivery) -> Value {
    json!({
        "delivery_icount": delivery.key.delivery_icount,
        "src_node": delivery.key.src_node,
        "seq": delivery.key.seq,
        "frame_id": delivery.frame_id,
        "payload_hex": encode_hex(&delivery.payload),
    })
}

fn frame_draws_json(draws: &FrameDraws) -> Value {
    json!({
        "jitter": draws.jitter,
        "reorder": draws.reorder,
        "loss": draws.loss,
        "additional_loss": draws.additional_loss,
        "duplicate": draws.duplicate,
        "corrupt": draws.corrupt,
        "corruption_selectors": draws.corruption_selectors,
    })
}

fn netlink_error_json(err: &DeviceError) -> Result<Value, Box<dyn Error>> {
    match err {
        DeviceError::LinkLatencyBelowFloor {
            base_latency_ticks,
            floor_ticks,
        } => Ok(json!({
            "kind": "link_latency_below_floor",
            "base_latency_ticks": base_latency_ticks,
            "floor_ticks": floor_ticks,
        })),
        DeviceError::TickOverflow {
            base_tick,
            delta_ticks,
        } => Ok(json!({
            "kind": "tick_overflow",
            "base_tick": base_tick,
            "delta_ticks": delta_ticks,
        })),
        DeviceError::ResponseSequenceOverflow { sequence } => Ok(json!({
            "kind": "response_sequence_overflow",
            "sequence": sequence,
        })),
        DeviceError::DeliveryReorderedIntoPast {
            delivery_icount,
            consumer_frontier,
        } => Ok(json!({
            "kind": "delivery_reordered_into_past",
            "delivery_icount": delivery_icount,
            "consumer_frontier": consumer_frontier,
        })),
        DeviceError::ClockRegression {
            current_icount,
            limit_icount,
        } => Ok(json!({
            "kind": "clock_regression",
            "current_icount": current_icount,
            "limit_icount": limit_icount,
        })),
        other => Err(format!("unexpected netlink DeviceError: {other}").into()),
    }
}

/// Replays one `netlink_exec` case against Rust [`NetLink`] and asserts exact
/// bit-for-bit equality against `expected`.
pub fn replay_netlink_exec(name: &str, input: &Value, expected: &Value) -> TestResult {
    let src_node = u32_field(input, "src_node", 0)?;
    let base_latency = u64_field(input, "base_latency_ticks", 1000);
    let floor_ticks = u64_field(input, "floor_ticks", 1);
    let init_faults = match opt_obj(input, "faults") {
        Some(fj) => parse_link_faults(fj)?,
        None => LinkFaults::none(),
    };

    let mut link = match NetLink::new(src_node, base_latency, floor_ticks, init_faults) {
        Ok(link) => link,
        Err(err) => {
            let actual = json!({
                "ok": false,
                "error": netlink_error_json(&err)?,
            });
            assert_eq!(actual, *expected, "netlink_exec {name} construction error");
            return Ok(());
        }
    };

    let root_seed = u64_field(input, "root_seed", 0);
    let rng_domain = input
        .get("rng_domain")
        .and_then(Value::as_str)
        .unwrap_or(DECISION_RNG_NAME_HASH_DOMAIN);
    let rng_name = input
        .get("rng_name")
        .and_then(Value::as_str)
        .unwrap_or("netlink");
    let mut stream = DeviceRng::fork(root_seed, rng_domain, rng_name);

    let steps = array_field(input, "steps");
    let mut step_results = Vec::with_capacity(steps.len());

    for step in steps {
        let op = step
            .get("op")
            .and_then(Value::as_str)
            .ok_or("missing netlink step op")?;
        let step_json = match op {
            "emit" => {
                let frame = parse_frame(step)?;
                let draws = match opt_obj(step, "draws") {
                    Some(dj) => parse_frame_draws(dj)?,
                    None => FrameDraws::default(),
                };
                let policy = parse_past_policy(
                    step.get("policy")
                        .and_then(Value::as_str)
                        .unwrap_or("fail_loud"),
                )?;
                match link.emit(&frame, &draws, policy) {
                    Ok(outcome) => json!({
                        "op": "emit",
                        "ok": true,
                        "deliveries": outcome.deliveries.iter().map(delivery_json).collect::<Vec<_>>(),
                    }),
                    Err(err) => json!({
                        "op": "emit",
                        "ok": false,
                        "error": netlink_error_json(&err)?,
                    }),
                }
            }
            "emit_from_rng" => {
                let frame = parse_frame(step)?;
                let policy = parse_past_policy(
                    step.get("policy")
                        .and_then(Value::as_str)
                        .unwrap_or("fail_loud"),
                )?;
                match link.emit_with_rng_draws(&frame, &mut stream, policy) {
                    Ok((outcome, draws)) => json!({
                        "op": "emit_from_rng",
                        "ok": true,
                        "draws": frame_draws_json(&draws),
                        "deliveries": outcome.deliveries.iter().map(delivery_json).collect::<Vec<_>>(),
                    }),
                    Err(err) => json!({
                        "op": "emit_from_rng",
                        "ok": false,
                        "error": netlink_error_json(&err)?,
                    }),
                }
            }
            "emit_with_event_rng" => {
                let frame = parse_frame(step)?;
                let key = LinkFrameDrawKey {
                    direction: u8_field(step, "direction", 0)?,
                    producer_sequence: u64_field(step, "producer_sequence", 0),
                };
                let encoded_key = key.encode();
                let cursor = u64_field(step, "cursor", link.rng_position());
                let policy = parse_past_policy(
                    step.get("policy")
                        .and_then(Value::as_str)
                        .unwrap_or("fail_loud"),
                )?;
                let mut ev_stream =
                    DeviceRng::for_event(root_seed, rng_domain, rng_name, &encoded_key);
                match link.emit_with_event_rng_draws(&frame, &mut ev_stream, cursor, policy) {
                    Ok((outcome, draws)) => json!({
                        "op": "emit_with_event_rng",
                        "ok": true,
                        "draw_key_hex": encode_hex(&encoded_key),
                        "draws": frame_draws_json(&draws),
                        "deliveries": outcome.deliveries.iter().map(delivery_json).collect::<Vec<_>>(),
                    }),
                    Err(err) => json!({
                        "op": "emit_with_event_rng",
                        "ok": false,
                        "error": netlink_error_json(&err)?,
                    }),
                }
            }
            "deliver_due" => {
                let limit = u64_field(step, "limit", 0);
                match link.advance_to(limit) {
                    Ok(due) => json!({
                        "op": "deliver_due",
                        "ok": true,
                        "deliveries": due.iter().map(delivery_json).collect::<Vec<_>>(),
                    }),
                    Err(err) => json!({
                        "op": "deliver_due",
                        "ok": false,
                        "error": netlink_error_json(&err)?,
                    }),
                }
            }
            "set_faults" => {
                let next_faults = match opt_obj(step, "faults") {
                    Some(fj) => parse_link_faults(fj)?,
                    None => LinkFaults::none(),
                };
                link.set_faults(next_faults);
                json!({
                    "op": "set_faults",
                    "ok": true,
                    "effective_latency_ticks": link.effective_latency_ticks(),
                    "lookahead_recompute_pending": link.lookahead_recompute_pending(),
                })
            }
            "drop_inflight" => {
                let dropped = link.drop_inflight();
                json!({
                    "op": "drop_inflight",
                    "ok": true,
                    "dropped": dropped.iter().map(delivery_json).collect::<Vec<_>>(),
                })
            }
            "serialization_delay" => {
                let len_bytes = u64_field(step, "len_bytes", 0);
                let bps = u64_field(step, "bits_per_sec", 0);
                let probe_faults = LinkFaults {
                    bandwidth_bits_per_sec: vec![bps],
                    ..LinkFaults::none()
                };
                let saturating = probe_faults.serialization_delay_ticks(len_bytes);
                let checked = if bps == 0 {
                    None
                } else {
                    // Verify the real `NetLink::emit` path also checks `serialization_rate_cap_bps`
                    // with exact u128 arithmetic when `bps > 0`.
                    let mut effects = ResolvedNetworkFrameEffects::default();
                    effects.constrain_rate(bps)?;
                    let probe_frame = Frame::new(0, 0, vec![0_u8; usize::try_from(len_bytes)?])
                        .with_resolved_effects(effects);
                    let mut probe_link = NetLink::new(0, 1, 1, LinkFaults::none())?;
                    match probe_link.emit(
                        &probe_frame,
                        &FrameDraws::default(),
                        PastDeliveryPolicy::FailLoud,
                    ) {
                        Ok(outcome) => outcome
                            .deliveries
                            .first()
                            .and_then(|d| d.key.delivery_icount.checked_sub(1)),
                        Err(DeviceError::TickOverflow { .. }) => None,
                        Err(other) => return Err(format!("unexpected probe error: {other}").into()),
                    }
                };
                json!({
                    "op": "serialization_delay",
                    "checked": checked,
                    "saturating": saturating,
                })
            }
            other => return Err(format!("unknown netlink_exec step op `{other}`").into()),
        };
        step_results.push(step_json);
    }

    let snap = link.snapshot();
    let actual = json!({
        "ok": true,
        "steps": step_results,
        "state": {
            "current_icount": link.current_icount(),
            "effective_latency_ticks": link.effective_latency_ticks(),
            "next_seq": snap.next_seq,
            "rng_position": link.rng_position(),
            "tx_free_at": link.tx_free_at(),
            "inflight_len": link.inflight_len(),
            "next_event": link.next_exact_local_event(),
            "lookahead_recompute_pending": link.lookahead_recompute_pending(),
        },
    });

    assert_eq!(actual, *expected, "netlink_exec `{name}` mismatch");
    Ok(())
}
