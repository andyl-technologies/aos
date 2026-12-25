//! Queue delivery bounds shared between the hybrid Worker installer and config schema.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::*;

/// Independently selected queue delivery bounds, separate from isolate pools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectQueueDeliveryPolicy {
    /// Maximum jobs delivered in one queue invocation.
    pub maximum_batch_size: WireInteger,
    /// Maximum concurrent global invocations; absent only for unsupported emulator delivery.
    pub maximum_concurrent_invocations: Option<WireInteger>,
}

impl DirectQueueDeliveryPolicy {
    /// Checks delivery bounds against the participating isolate's class ceiling.
    ///
    /// # Errors
    /// Returns an error for unsupported invocation bounds or excessive batch sizes.
    pub fn validate(&self, class_ceiling: u64) -> Result<()> {
        ensure!(
            (1..=class_ceiling).contains(&self.maximum_batch_size.get())
                && self
                    .maximum_concurrent_invocations
                    .as_ref()
                    .is_none_or(|bound| (1..=32).contains(&bound.get())),
            "direct queue delivery policy invalid"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_delivery_policy_enforces_batch_and_invocation_ceilings() {
        let mut policy = DirectQueueDeliveryPolicy {
            maximum_batch_size: WireInteger::new(4),
            maximum_concurrent_invocations: Some(WireInteger::new(2)),
        };
        policy.validate(4).unwrap();
        assert!(policy.validate(3).is_err());

        policy.maximum_concurrent_invocations = Some(WireInteger::new(33));
        assert!(policy.validate(4).is_err());

        policy.maximum_concurrent_invocations = Some(WireInteger::new(0));
        assert!(policy.validate(4).is_err());

        policy.maximum_concurrent_invocations = None;
        policy.validate(4).unwrap();
    }
}
