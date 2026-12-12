//! Unit tests for Hub route specification merging and update masks.

use super::spec::*;
use super::*;
use crate::cli::{HubAccessPolicyArgs, HubRouteSpecArgs};

#[test]
fn direct_route_updates_preserve_the_resolved_base_path() {
    let current = hub_types::RouteSpec {
        endpoint_id: "endpoint:cdn".into(),
        endpoint_generation: 3,
        base_path: "/andyl/experimental".into(),
        capabilities: Some(hub_types::RouteCapabilities {
            serves_git: true,
            ..Default::default()
        }),
        target: Some(hub_types::RouteTarget {
            target: Some(hub_types::route_target::Target::DirectGatewayPlacement(
                hub_types::DirectGatewayPlacementTarget {
                    placement_name: "primary".into(),
                    gateway_id: "gateway:cdn".into(),
                    gateway_generation: 1,
                },
            )),
        }),
        ..Default::default()
    };
    let input = HubRouteSpecArgs {
        endpoint: None,
        endpoint_generation: Some(4),
        base_path: None,
        mode: None,
        placement: None,
        placement_policy: None,
        gateway: Some("gateway:cdn@2".into()),
        serves: vec![],
        policy: HubAccessPolicyArgs::default(),
    };

    let updated = merge_route_spec(current, &input).unwrap();

    assert_eq!(updated.base_path, "/andyl/experimental");
    assert_eq!(updated.endpoint_generation, 4);
    let Some(hub_types::route_target::Target::DirectGatewayPlacement(target)) =
        updated.target.and_then(|target| target.target)
    else {
        panic!("expected a direct gateway target");
    };
    assert_eq!(target.gateway_generation, 2);
}

#[test]
fn route_update_masks_name_each_changed_wire_field_once() {
    let input = HubRouteSpecArgs {
        endpoint: None,
        endpoint_generation: Some(2),
        base_path: None,
        mode: Some("hub-proxy".into()),
        placement: Some("primary".into()),
        placement_policy: None,
        gateway: None,
        serves: vec!["web".into()],
        policy: HubAccessPolicyArgs {
            access: Some("public".into()),
            ..Default::default()
        },
    };

    assert_eq!(
        route_update_mask(&input),
        [
            "spec.endpoint_generation",
            "spec.target",
            "spec.access_policy",
            "spec.capabilities",
        ]
    );
}
