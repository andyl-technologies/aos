//! Typed request and response messages for Worker coordination operations.
//!
//! Each response carries its operation kind, so callers reject a missing or
//! mismatched response rather than supplying a permissive default.

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// A coordinator operation sent from the Worker to its Durable Object.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Command {
    /// Records one attempt against a fixed-window budget.
    Admit {
        class: String,
        key: String,
        window: i64,
        budget: i64,
    },
    /// Acquires or refreshes a holder's lease.
    AcquireLease {
        key: String,
        holder: String,
        ttl: i64,
        now: i64,
    },
    /// Releases a lease only when the named holder owns it.
    ReleaseLease { key: String, holder: String },
    /// Advances a monotonic floor when the proposed value is greater.
    AdvanceFloor { key: String, value: i64 },
}

/// The result of one coordinator operation.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(crate) enum CmdReply {
    /// Reports a fixed-window admission decision.
    Admission { admitted: bool },
    /// Reports lease acquisition or the current conflicting holder.
    Lease {
        acquired: bool,
        conflict: Option<String>,
    },
    /// Confirms that lease release processing completed.
    Released,
    /// Reports whether a monotonic floor advanced.
    Floor { accepted: bool },
}

impl CmdReply {
    /// Extracts an admission response and rejects every other operation kind.
    pub(crate) fn into_admission(self) -> anyhow::Result<bool> {
        match self {
            CmdReply::Admission { admitted } => Ok(admitted),
            _ => Err(anyhow::anyhow!("unexpected coordinator admission reply")),
        }
    }

    /// Extracts a lease response and rejects every other operation kind.
    pub(crate) fn into_lease(self) -> anyhow::Result<Option<String>> {
        match self {
            CmdReply::Lease {
                acquired: true,
                conflict: None,
            } => Ok(None),
            CmdReply::Lease {
                acquired: false,
                conflict: Some(holder),
            } => Ok(Some(holder)),
            CmdReply::Lease { .. } => Err(anyhow::anyhow!("inconsistent coordinator lease reply")),
            _ => Err(anyhow::anyhow!("unexpected coordinator lease reply")),
        }
    }

    /// Confirms a release response and rejects every other operation kind.
    pub(crate) fn into_release(self) -> anyhow::Result<()> {
        match self {
            CmdReply::Released => Ok(()),
            _ => Err(anyhow::anyhow!("unexpected coordinator release reply")),
        }
    }

    /// Extracts a floor response and rejects every other operation kind.
    pub(crate) fn into_floor(self) -> anyhow::Result<bool> {
        match self {
            CmdReply::Floor { accepted } => Ok(accepted),
            _ => Err(anyhow::anyhow!("unexpected coordinator floor reply")),
        }
    }
}

/// Storage prefix for fixed-window rate-limit counter keys in `CoordinatorObject`.
pub(crate) const COUNTER_KEY_PREFIX: &str = "c:";

/// Returns the immediately preceding window key for `(class, key)` when
/// `window` is a positive time-bucketed window (`window > 1`).
///
/// Window `0` is reserved for single-use ephemeral claims (`ephemeral_consume`)
/// and is never treated as a sliding rate-limit bucket.
#[must_use]
pub(crate) fn previous_counter_key(class: &str, key: &str, window: i64) -> Option<String> {
    (window > 1).then(|| format!("{COUNTER_KEY_PREFIX}{class}:{key}:{}", window - 1))
}

/// Parses the trailing numeric window from a `c:{class}:{key}:{window}` storage key.
#[must_use]
pub(crate) fn parse_counter_key_window(storage_key: &str) -> Option<i64> {
    let rest = storage_key.strip_prefix(COUNTER_KEY_PREFIX)?;
    let (prefix, tail) = rest.rsplit_once(':')?;
    if prefix.is_empty() {
        return None;
    }
    tail.parse::<i64>().ok()
}

/// Reports whether `storage_key` is a time-windowed rate-limit counter key
/// whose window has fallen strictly before `cutoff_window`.
///
/// Keys with `window <= 0` (such as `ephemeral_consume` single-use claims) or
/// non-counter keys (`l:*`, `f:*`) always return `false`.
#[must_use]
pub(crate) fn is_expired_counter_key(storage_key: &str, cutoff_window: i64) -> bool {
    parse_counter_key_window(storage_key).is_some_and(|window| window > 0 && window < cutoff_window)
}

/// Decodes a coordinator response while retaining useful protocol context.
pub(crate) fn decode_reply(bytes: &[u8]) -> anyhow::Result<CmdReply> {
    serde_json::from_slice(bytes).context("decode coordinator reply")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_and_mismatched_replies_are_rejected() {
        assert!(decode_reply(br#"{}"#).is_err());

        let floor = decode_reply(br#"{"result":"floor","accepted":true}"#)
            .expect("tagged floor reply should decode");
        assert!(floor.into_admission().is_err());
    }

    #[test]
    fn each_reply_requires_its_result_value() {
        assert!(decode_reply(br#"{"result":"admission"}"#).is_err());
        assert!(decode_reply(br#"{"result":"lease"}"#).is_err());
        assert!(decode_reply(br#"{"result":"floor"}"#).is_err());

        let lease = decode_reply(br#"{"result":"lease","acquired":true,"conflict":null}"#)
            .expect("complete lease reply should decode");
        assert_eq!(lease.into_lease().expect("lease result"), None);

        let inconsistent =
            decode_reply(br#"{"result":"lease","acquired":true,"conflict":"other-publisher"}"#)
                .expect("typed but inconsistent lease reply should decode");
        assert!(inconsistent.into_lease().is_err());
    }

    #[test]
    fn commands_and_remaining_reply_kinds_are_typed() {
        let command = serde_json::to_value(Command::AdvanceFloor {
            key: "channel:stable".into(),
            value: 42,
        })
        .expect("floor command should encode");
        assert_eq!(command["op"], "advance_floor");

        let released =
            decode_reply(br#"{"result":"released"}"#).expect("release reply should decode");
        released.into_release().expect("release result");

        let floor = decode_reply(br#"{"result":"floor","accepted":false}"#)
            .expect("floor reply should decode");
        assert!(!floor.into_floor().expect("floor result"));
    }

    #[test]
    fn counter_key_expiry_prunes_old_windows_and_preserves_live_and_ephemeral() {
        assert_eq!(
            previous_counter_key("browse_search", "192.0.2.1", 100).as_deref(),
            Some("c:browse_search:192.0.2.1:99")
        );
        assert_eq!(previous_counter_key("ephemeral_consume", "k", 0), None);
        assert_eq!(previous_counter_key("browse_search", "k", 1), None);

        // Keys with IPv6 colons still parse their trailing window accurately.
        assert!(is_expired_counter_key("c:password_ip:2001:db8::1:98", 100));
        assert!(!is_expired_counter_key(
            "c:password_ip:2001:db8::1:100",
            100
        ));
        assert!(!is_expired_counter_key(
            "c:password_ip:2001:db8::1:101",
            100
        ));

        // Window 0 (ephemeral single-use claims) and non-counter keys are never evicted.
        assert!(!is_expired_counter_key(
            "c:ephemeral_consume:device:abc:0",
            100
        ));
        assert!(!is_expired_counter_key("l:publish:1", 100));
        assert!(!is_expired_counter_key("f:channel:stable", 100));
    }
}
