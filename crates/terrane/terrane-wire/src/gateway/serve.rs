//! Pure read and write route handlers for the Terrane gateway
//! (`Terrane.Wire.Gateway`).
//!
//! Implements [`serve_read`] for all read-only routes (shared with
//! [`crate::edge`]) and the write handlers `serve_pack_put` and `serve_ref_put`
//! used by [`super::handle`] and [`super::handle_mut`].

use terrane_authz::{AuthzRequest, Caveat, Token, Verb};
use terrane_core::base::Digest;
use terrane_core::refs::{
    RefName, RefOutcome, RefRecord, RefTarget, RefWrite, check as check_ref_write, epoch_of,
};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::records::{LogEntry, Tombstone};
use terrane_format::ref_record::decode_ref_record;
use terrane_pack::PackVerifier;
use terrane_trust::domains::{Answer, Query, observe};

use super::codec::{Effect, GatewayBody, GatewayResponse};
use super::{
    CollectTiming, DEFAULT_PACK_NONCE, GatewayConfig, GatewayReader, GatewayRequest, GatewayStore,
};
use crate::body::{PresignLink, decode_has_request, decode_presign_request};
use crate::errors::Outcome;
use crate::route::{Condition, Route, format_etag, ref_path};

/// Handles any read route against an already-masked `store`
/// (`Terrane.Wire.Gateway.serveRead`).
#[must_use]
pub fn serve_read<R: GatewayReader>(
    reader: &R,
    readable: &[Domain],
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    request: &GatewayRequest,
    route: &Route,
) -> GatewayResponse {
    match route {
        Route::Store => GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::Info(reader.store_info().to_vec()),
        },
        Route::Has(domain) => {
            let Ok(raw_ids) = decode_has_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let live_store = masked_store.to_domain_store(true);
            let parsed: Vec<Option<Digest>> = raw_ids
                .iter()
                .map(|raw| Digest::try_from(raw.as_slice()).ok())
                .collect();
            let valid_ids: Vec<Digest> = parsed.iter().copied().flatten().collect();
            let valid_bits = if valid_ids.is_empty() {
                Vec::new()
            } else {
                match observe(
                    |id| reader.children(id),
                    readable,
                    &live_store,
                    &Query::Has {
                        domain: domain.clone(),
                        ids: valid_ids,
                    },
                ) {
                    Answer::Bits(bits) => bits,
                    _ => Vec::new(),
                }
            };
            let mut valid_iter = valid_bits.into_iter();
            let present = parsed
                .into_iter()
                .map(|slot| match slot {
                    Some(_) => valid_iter.next().unwrap_or(false),
                    None => false,
                })
                .collect();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Bitmap(present),
            }
        }
        Route::PackGet(domain, pack) => {
            let all_store = masked_store.to_domain_store(false);
            match observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Index {
                    domain: domain.clone(),
                    pack: *pack,
                },
            ) {
                Answer::Members(Some(_)) => GatewayResponse {
                    outcome: if request.range.is_some() {
                        Outcome::PartialContent
                    } else {
                        Outcome::Ok
                    },
                    body: GatewayBody::Pack {
                        domain: domain.clone(),
                        id: *pack,
                        range: request.range,
                    },
                },
                _ => GatewayResponse::absent(),
            }
        }
        Route::Index(domain, pack) => {
            let all_store = masked_store.to_domain_store(false);
            let observed = observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Index {
                    domain: domain.clone(),
                    pack: *pack,
                },
            );
            let stored = masked_store
                .get_shelf(domain)
                .and_then(|s| s.pack_index(pack));
            match (observed, stored) {
                (Answer::Members(Some(_)), Some(index)) => GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Index(index.clone()),
                },
                _ => GatewayResponse::absent(),
            }
        }
        Route::Presign(domain) => {
            let Ok(ranges) = decode_presign_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let all_store = masked_store.to_domain_store(false);
            let shelf = masked_store.get_shelf(domain);
            let expires = now.saturating_add(reader.presign_lifetime_secs());
            let links = ranges
                .into_iter()
                .map(|range| {
                    let pack = range.pack_digest()?;
                    match observe(
                        |id| reader.children(id),
                        readable,
                        &all_store,
                        &Query::Presign {
                            domain: domain.clone(),
                            pack,
                        },
                    ) {
                        Answer::Url(Some((dom, id))) => {
                            let nonce = shelf.map_or(DEFAULT_PACK_NONCE, |s| s.nonce_of(&id));
                            let url = reader.sign_url(
                                &StoreKey::Pack {
                                    domain: dom,
                                    id,
                                    nonce,
                                },
                                expires,
                            );
                            Some(PresignLink { url, expires })
                        }
                        _ => None,
                    }
                })
                .collect();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Links(links),
            }
        }
        Route::RefGet(domain, name) => {
            let Some(record) = masked_store.get_shelf(domain).and_then(|s| s.record(name)) else {
                return GatewayResponse::absent();
            };
            if request.if_none_match.as_deref() == Some(format_etag(record.seq).as_slice()) {
                GatewayResponse {
                    outcome: Outcome::NotModified,
                    body: GatewayBody::None,
                }
            } else {
                GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Record(record.clone()),
                }
            }
        }
        Route::RefList(domain, prefix) => {
            let all_store = masked_store.to_domain_store(false);
            let scope = token.scope();
            let rows = match observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Refs {
                    domain: domain.clone(),
                    prefix: prefix.clone(),
                },
            ) {
                Answer::Names(all_rows) => all_rows
                    .into_iter()
                    .filter(|(path, _)| {
                        scope.permits(
                            now,
                            |d, p| masked_store.epoch_of_path(d, p),
                            &AuthzRequest {
                                domain: domain.clone(),
                                ref_name: Some(path.clone()),
                                verb: Verb::Read,
                            },
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Listing(rows),
            }
        }
        Route::Log(domain, name, start) => {
            let records = masked_store
                .get_shelf(domain)
                .map(|shelf| {
                    shelf
                        .logs
                        .iter()
                        .filter(|(entry_name, rec)| entry_name == name && rec.seq >= *start)
                        .map(|(_, rec)| rec.clone())
                        .collect()
                })
                .unwrap_or_default();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Log(records),
            }
        }
        Route::PackPut(_, _) | Route::RefPut(_, _) => GatewayResponse::absent(),
    }
}

// ---------------------------------------------------------------------------
// Pack upload and ref compare-and-swap handlers
// ---------------------------------------------------------------------------

fn is_tombstone_recent(timing: CollectTiming, now: u64, mark: (Tombstone, u64)) -> bool {
    let since = mark.0.since(mark.1);
    u128::from(now) + u128::from(timing.skew) < u128::from(since) + u128::from(timing.delay)
}

pub(super) fn serve_pack_put<C: GatewayConfig>(
    config: &C,
    masked_store: &GatewayStore,
    now: u64,
    request: &GatewayRequest,
    domain: &Domain,
    pack: Digest,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.max_pack() {
        return (
            GatewayResponse {
                outcome: Outcome::TooLarge,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(index) = PackVerifier::verify(pack, &request.body, config.codec()) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let shelf = masked_store.get_shelf(domain);
    match (
        shelf.and_then(|s| s.pack_index(&pack)),
        shelf.and_then(|s| s.tombstone(&pack)),
    ) {
        (Some(_), None) => (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
        (Some(_), Some(mark)) => {
            if is_tombstone_recent(config.timing(), now, mark) {
                (
                    GatewayResponse {
                        outcome: Outcome::Ok,
                        body: GatewayBody::None,
                    },
                    vec![Effect::Restore {
                        domain: domain.clone(),
                        pack,
                        nonce: shelf.map_or(DEFAULT_PACK_NONCE, |s| s.nonce_of(&pack)),
                    }],
                )
            } else {
                (
                    GatewayResponse {
                        outcome: Outcome::Pending,
                        body: GatewayBody::None,
                    },
                    Vec::new(),
                )
            }
        }
        (None, Some(_)) => (
            GatewayResponse {
                outcome: Outcome::Pending,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
        (None, None) => {
            if request.body.len() > config.room() {
                (
                    GatewayResponse {
                        outcome: Outcome::Quota,
                        body: GatewayBody::None,
                    },
                    Vec::new(),
                )
            } else {
                (
                    GatewayResponse {
                        outcome: Outcome::Created,
                        body: GatewayBody::None,
                    },
                    vec![Effect::PutPack {
                        domain: domain.clone(),
                        pack,
                        nonce: config.pack_nonce(),
                        bytes: request.body.clone(),
                        index,
                    }],
                )
            }
        }
    }
}

fn condition_expected(
    current: Option<&RefRecord>,
    condition: Condition,
) -> Option<Option<RefRecord>> {
    match condition {
        Condition::IfNoneMatchStar => Some(None),
        Condition::IfMatch(seq) => match current {
            Some(record) if record.seq == seq => Some(Some(record.clone())),
            _ => None,
        },
        Condition::IfNoneMatch(_) => None,
    }
}

fn token_fence(token: &Token, path: &[Vec<u8>]) -> Option<u64> {
    for link in &token.links {
        for caveat in &link.block.caveats {
            if let Caveat::Epoch { name, value } = caveat
                && name.as_slice() == path
            {
                return Some(*value);
            }
        }
    }
    None
}

fn computes_descends<C: GatewayConfig>(
    config: &C,
    current: Option<&RefRecord>,
    new: &RefRecord,
) -> bool {
    match (current, &new.target) {
        (Some(old), RefTarget::Commit(new_id)) => match &old.target {
            RefTarget::Commit(old_id) => config.descends(new_id, old_id),
            RefTarget::Deleted => false,
        },
        _ => false,
    }
}

fn target_closed<R: GatewayReader>(
    reader: &R,
    readable: &[Domain],
    masked_store: &GatewayStore,
    domain: &Domain,
    target: &RefTarget,
) -> bool {
    match target {
        RefTarget::Deleted => true,
        RefTarget::Commit(id) => {
            let live_store = masked_store.to_domain_store(true);
            matches!(
                observe(
                    |obj| reader.children(obj),
                    readable,
                    &live_store,
                    &Query::Publish {
                        domain: domain.clone(),
                        commit: *id,
                    },
                ),
                Answer::Accepted(true)
            )
        }
    }
}

fn conflicted_response(
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    domain: &Domain,
    name: &RefName,
    current: Option<&RefRecord>,
) -> GatewayResponse {
    if token.scope().permits(
        now,
        |d, p| masked_store.epoch_of_path(d, p),
        &AuthzRequest {
            domain: domain.clone(),
            ref_name: Some(ref_path(name)),
            verb: Verb::Read,
        },
    ) {
        GatewayResponse {
            outcome: Outcome::Conflict(current.cloned()),
            body: GatewayBody::None,
        }
    } else {
        GatewayResponse::absent()
    }
}

pub(super) fn serve_ref_put<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    request: &GatewayRequest,
    target: (&Domain, &RefName),
) -> (GatewayResponse, Vec<Effect>) {
    let (domain, name) = target;
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let Some(condition) = Condition::parse_ref_put(
        request.if_match.as_deref(),
        request.if_none_match.as_deref(),
    ) else {
        return (
            GatewayResponse {
                outcome: Outcome::PreconditionRequired,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let Ok(new_record) = decode_ref_record(&request.body) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let current = masked_store.get_shelf(domain).and_then(|s| s.record(name));
    let path = ref_path(name);

    let Some(expected) = condition_expected(current, condition) else {
        return (
            conflicted_response(masked_store, now, token, domain, name, current),
            Vec::new(),
        );
    };

    if epoch_of(current) < new_record.epoch
        && !token.scope().permits(
            now,
            |d, p| masked_store.epoch_of_path(d, p),
            &AuthzRequest {
                domain: domain.clone(),
                ref_name: Some(path.clone()),
                verb: Verb::Admin,
            },
        )
    {
        return (GatewayResponse::absent(), Vec::new());
    }

    if !target_closed(config, readable, masked_store, domain, &new_record.target) {
        return (GatewayResponse::absent(), Vec::new());
    }

    // Commit target validity is checked strictly AFTER closure so callers
    // cannot probe objects outside their readable domains.
    if let RefTarget::Commit(commit_id) = new_record.target
        && !config.commit_valid(&commit_id)
    {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let write = RefWrite {
        name: name.clone(),
        expected: expected.clone(),
        new: new_record.clone(),
        fence: token_fence(token, &path),
        descends: computes_descends(config, current, &new_record),
        now,
    };

    match check_ref_write(config.timing().delay, current, &write) {
        RefOutcome::Written => {
            let commit_stamp = match new_record.target {
                RefTarget::Commit(id) => Some(config.stamp(&id)),
                RefTarget::Deleted => None,
            };
            let log_entry = LogEntry {
                record: new_record.clone(),
                commit: commit_stamp,
            };
            let outcome = if current.is_some() {
                Outcome::Ok
            } else {
                Outcome::Created
            };
            (
                GatewayResponse {
                    outcome,
                    body: GatewayBody::Record(new_record.clone()),
                },
                vec![
                    Effect::SwapRef {
                        domain: domain.clone(),
                        name: name.clone(),
                        expected,
                        new: new_record,
                    },
                    Effect::AppendLog {
                        domain: domain.clone(),
                        name: name.clone(),
                        entry: log_entry,
                    },
                ],
            )
        }
        RefOutcome::Conflict => (
            conflicted_response(masked_store, now, token, domain, name, current),
            Vec::new(),
        ),
        RefOutcome::Fenced => (GatewayResponse::absent(), Vec::new()),
        RefOutcome::BadName | RefOutcome::Invalid => (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_tombstone_recent_handles_u64_max_without_overflow() {
        let timing = CollectTiming {
            window: 10,
            grace: 10,
            delay: 500,
            skew: 300,
            list_lag: 10,
        };
        // `u64::MAX + 300` vs `u64::MAX + 500`: saturating_add would falsely
        // collapse both sides to `u64::MAX` and return `false`.
        let mark = (
            Tombstone {
                epoch: 1,
                written: u64::MAX,
            },
            0,
        );
        assert!(is_tombstone_recent(timing, u64::MAX, mark));

        // When skew == delay at the same timestamp, `now + skew == since + delay`,
        // so strict `<` returns `false`.
        let equal_timing = CollectTiming {
            delay: 300,
            skew: 300,
            ..timing
        };
        assert!(!is_tombstone_recent(equal_timing, u64::MAX, mark));
    }
}
