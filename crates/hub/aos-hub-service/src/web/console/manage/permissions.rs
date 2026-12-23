//! Plain-language names for the Hub's permission verbs.
//!
//! The wire verbs (`cache.gc.execute`) stay visible where precision matters,
//! but nobody should have to learn them to decide what a token can do.

/// One permission as shown to people.
pub(crate) struct PermissionInfo {
    /// Wire verb.
    pub(crate) verb: &'static str,
    /// Short label, phrased as something the holder can do.
    pub(crate) label: &'static str,
    /// Heading the permission is listed under.
    pub(crate) group: &'static str,
}

const fn info(verb: &'static str, label: &'static str, group: &'static str) -> PermissionInfo {
    PermissionInfo { verb, label, group }
}

/// Every permission verb, in the order it is offered.
pub(crate) const PERMISSIONS: &[PermissionInfo] = &[
    info("read", "View and download", "Packages and releases"),
    info(
        "publish",
        "Publish releases and cache objects",
        "Packages and releases",
    ),
    info(
        "channel.advance",
        "Move releases through channels",
        "Packages and releases",
    ),
    info(
        "keys.manage",
        "Manage signing keys",
        "Packages and releases",
    ),
    info(
        "registry.configure",
        "Change registry and cache settings",
        "Packages and releases",
    ),
    info("storage.manage", "Manage storage", "Storage"),
    info("binding.read", "View storage bindings", "Storage"),
    info("binding.manage", "Manage storage bindings", "Storage"),
    info("binding.grant", "Share storage bindings", "Storage"),
    info("placement.read", "View storage and replicas", "Storage"),
    info("placement.manage", "Manage storage and replicas", "Storage"),
    info(
        "placement_policy.read",
        "View placement policies",
        "Storage",
    ),
    info(
        "placement_policy.manage",
        "Manage placement policies",
        "Storage",
    ),
    info("domain.read", "View domains", "Delivery"),
    info("domain.manage", "Manage domains", "Delivery"),
    info("network_policy.read", "View network policies", "Delivery"),
    info(
        "network_policy.manage",
        "Manage network policies",
        "Delivery",
    ),
    info("network_policy.grant", "Share network policies", "Delivery"),
    info("endpoint.read", "View endpoints", "Delivery"),
    info("endpoint.manage", "Manage endpoints", "Delivery"),
    info("endpoint.grant", "Share endpoints", "Delivery"),
    info("gateway.read", "View gateways", "Delivery"),
    info("gateway.manage", "Manage gateways", "Delivery"),
    info("gateway.grant", "Share gateways", "Delivery"),
    info("route.read", "View routes", "Delivery"),
    info("route.manage", "Manage routes", "Delivery"),
    info(
        "topology.reconcile",
        "Report storage and delivery state (for controllers)",
        "Delivery",
    ),
    info(
        "cache.retention.manage",
        "Manage what caches keep",
        "Cache cleanup",
    ),
    info("cache.gc.plan", "Preview cache cleanup", "Cache cleanup"),
    info("cache.gc.execute", "Run cache cleanup", "Cache cleanup"),
    info(
        "cache.lease.self",
        "Hold its own cache leases (for service accounts)",
        "Cache cleanup",
    ),
    info(
        "assessment.read",
        "View security assessments",
        "Security assessments",
    ),
    info(
        "assessment.scan",
        "Start and cancel scans",
        "Security assessments",
    ),
    info(
        "assessment.schedule.manage",
        "Manage scan schedules",
        "Security assessments",
    ),
    info(
        "assessment.alert.acknowledge",
        "Acknowledge alerts",
        "Security assessments",
    ),
    info(
        "assessment.disposition.review",
        "Accept or reject findings",
        "Security assessments",
    ),
    info(
        "tokens.self",
        "Manage your own access tokens",
        "People and access",
    ),
    info(
        "tokens.manage",
        "Manage everyone's access tokens",
        "People and access",
    ),
    info(
        "members.manage",
        "Manage members and webhooks",
        "People and access",
    ),
    info(
        "audit.read",
        "View activity and the audit log",
        "People and access",
    ),
    info(
        "iam.admin",
        "Full administration, including deletion",
        "People and access",
    ),
];

/// Returns the plain-language label for a wire verb, or the verb itself.
pub(crate) fn label(verb: &str) -> &str {
    PERMISSIONS
        .iter()
        .find(|permission| permission.verb == verb)
        .map_or(verb, |permission| permission.label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_model::domain::{Role, iam};

    #[test]
    fn every_grantable_permission_has_a_label() {
        for permission in iam::role_grants(Role::Owner) {
            assert!(
                PERMISSIONS
                    .iter()
                    .any(|info| info.verb == permission.as_str()),
                "{} needs a plain-language label",
                permission.as_str()
            );
        }
    }
}
