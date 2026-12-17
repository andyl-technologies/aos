//! Black-box and white-box post-boot readiness triggers for hot-fork templates.
//!
//! Unmodified OSS VMs running without any Crucible guest SDK cannot emit the
//! white-box `lifecycle.setup_complete` marker. [`PostBootReadinessTrigger`]
//! provides strictly deterministic, host-observable readiness predicates
//! evaluated over canonical scheduler event-log entries and virtual time:
//!
//! - [`PostBootReadinessTrigger::GuestMarker`] (default): preserves existing
//!   `lifecycle.setup_complete` behavior across all VM nodes.
//! - [`PostBootReadinessTrigger::ConsolePattern`]: streaming KMP substring
//!   matching over `ConsoleOutput` bytes with zero ReDoS risk and no wall-clock.
//! - [`PostBootReadinessTrigger::NetworkPortReady`]: deterministic Ethernet /
//!   IPv4 / IPv6 TCP or UDP traffic observation from the target VM node.
//! - [`PostBootReadinessTrigger::VirtualTimeHorizon`]: deterministic virtual
//!   time threshold (`frontier.ticks >= ticks`).
//! - [`PostBootReadinessTrigger::AllOf`]: bounded conjunction of child triggers.
//!
//! ## Wire format (JSON)
//!
//! ```json
//! {
//!   "kind": "all_of",
//!   "parameters": [
//!     {
//!       "kind": "console_pattern",
//!       "parameters": { "node": { "name": "vm-0" }, "pattern": "READY", "match_count": 1 }
//!     },
//!     {
//!       "kind": "virtual_time_horizon",
//!       "parameters": { "ticks": 5000000 }
//!     }
//!   ]
//! }
//! ```

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use super::console_automaton::ConsoleSubstringAutomaton;
use super::{ObservableEventPayload, SchedulerEventLogEntry, SchedulerEventLogPayload};
use crate::backend::deterministic_node_mac;
use crate::model::{NodeId, VirtualTime};

/// Maximum UTF-8 byte length admitted for one [`PostBootReadinessTrigger::ConsolePattern`].
pub const MAX_POST_BOOT_READINESS_PATTERN_BYTES: usize = 4_096;

/// Maximum required match count admitted for one [`PostBootReadinessTrigger::ConsolePattern`].
pub const MAX_POST_BOOT_READINESS_MATCH_COUNT: u32 = 10_000;

/// Maximum direct children admitted in one [`PostBootReadinessTrigger::AllOf`].
pub const MAX_POST_BOOT_READINESS_ALL_OF_CHILDREN: usize = 32;

/// Maximum nesting depth admitted for recursive [`PostBootReadinessTrigger::AllOf`] trees.
pub const MAX_POST_BOOT_READINESS_NESTING_DEPTH: usize = 8;

/// Maximum total trigger nodes admitted across one [`PostBootReadinessTrigger`] tree.
pub const MAX_POST_BOOT_READINESS_TOTAL_NODES: usize = 64;

const ETHERNET_HEADER_BYTES: usize = 14;
const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const TCP_FLAG_RST: u8 = 0x04;

/// Transport protocol observed by [`PostBootReadinessTrigger::NetworkPortReady`].
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessTransportProto {
    /// Transmission Control Protocol (IP protocol 6).
    Tcp,
    /// User Datagram Protocol (IP protocol 17).
    Udp,
}

/// Deterministic post-boot readiness predicate controlling when a one-shot
/// campaign hot-fork template is captured.
///
/// [`Default::default`] returns [`Self::GuestMarker`] for full backward
/// compatibility with existing white-box scenarios.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "kind",
    content = "parameters",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum PostBootReadinessTrigger {
    /// Waits until every VM node emits `lifecycle.setup_complete`.
    #[default]
    GuestMarker,
    /// Waits until deterministic console bytes match `pattern` at least
    /// `match_count` times via a streaming KMP automaton.
    ConsolePattern {
        /// Optional VM node scope; `None` matches console output from any VM node.
        node: Option<NodeId>,
        /// Non-empty literal substring to match deterministically.
        pattern: String,
        /// Required completed match count (at least `1`).
        match_count: u32,
    },
    /// Waits until deterministic host-observed network traffic proves `node`
    /// is actively responding on `(port, proto)`.
    NetworkPortReady {
        /// VM node expected to serve on `port`.
        node: NodeId,
        /// Nonzero transport port number.
        port: u16,
        /// Transport protocol (`tcp` or `udp`).
        proto: ReadinessTransportProto,
    },
    /// Waits until the authoritative virtual-time frontier reaches at least `ticks`.
    VirtualTimeHorizon {
        /// Nonzero virtual-time threshold in simulation ticks.
        ticks: u64,
    },
    /// Fires once every child trigger has been satisfied.
    AllOf(Vec<PostBootReadinessTrigger>),
}

/// Fail-closed validation failure for [`PostBootReadinessTrigger`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum PostBootReadinessTriggerError {
    /// A `ConsolePattern` trigger specified an empty pattern string.
    #[error("post-boot readiness console pattern must be non-empty")]
    EmptyConsolePattern,
    /// A `ConsolePattern` trigger exceeded [`MAX_POST_BOOT_READINESS_PATTERN_BYTES`].
    #[error("post-boot readiness console pattern length {actual} exceeds limit {limit}")]
    PatternTooLong {
        /// Supplied pattern byte length.
        actual: usize,
        /// Hard byte ceiling.
        limit: usize,
    },
    /// A `ConsolePattern` trigger specified `match_count == 0`.
    #[error("post-boot readiness console match_count must be nonzero")]
    ZeroMatchCount,
    /// A `ConsolePattern` trigger exceeded [`MAX_POST_BOOT_READINESS_MATCH_COUNT`].
    #[error("post-boot readiness console match_count {actual} exceeds limit {limit}")]
    MatchCountExceeded {
        /// Supplied match count.
        actual: u32,
        /// Hard match-count ceiling.
        limit: u32,
    },
    /// A trigger named an empty VM node identifier.
    #[error("post-boot readiness node identifier must be non-empty")]
    EmptyNodeName,
    /// A `NetworkPortReady` trigger specified port zero.
    #[error("post-boot readiness network port must be nonzero")]
    ZeroPort,
    /// A `VirtualTimeHorizon` trigger specified zero ticks.
    #[error("post-boot readiness virtual-time horizon ticks must be nonzero")]
    ZeroVirtualTimeHorizon,
    /// An `AllOf` trigger contained no child triggers.
    #[error("post-boot readiness all_of trigger must contain at least one child")]
    EmptyAllOf,
    /// An `AllOf` trigger exceeded [`MAX_POST_BOOT_READINESS_ALL_OF_CHILDREN`].
    #[error("post-boot readiness all_of child count {actual} exceeds limit {limit}")]
    TooManyChildren {
        /// Supplied child count.
        actual: usize,
        /// Hard child-count ceiling.
        limit: usize,
    },
    /// Recursive `AllOf` nesting exceeded [`MAX_POST_BOOT_READINESS_NESTING_DEPTH`].
    #[error("post-boot readiness trigger nesting depth {actual} exceeds limit {limit}")]
    NestingDepthExceeded {
        /// Observed nesting depth.
        actual: usize,
        /// Hard nesting-depth ceiling.
        limit: usize,
    },
    /// Total trigger nodes across the tree exceeded [`MAX_POST_BOOT_READINESS_TOTAL_NODES`].
    #[error("post-boot readiness trigger total node count {actual} exceeds limit {limit}")]
    TotalNodesExceeded {
        /// Observed total trigger node count.
        actual: usize,
        /// Hard total-node ceiling.
        limit: usize,
    },
}

impl PostBootReadinessTrigger {
    /// Validates every field, cardinality bound, and recursion bound fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`PostBootReadinessTriggerError`] when any field is empty/zero or
    /// exceeds its hard structural bound.
    pub fn validate(&self) -> Result<(), PostBootReadinessTriggerError> {
        let mut total_nodes = 0usize;
        self.validate_recursive(0, &mut total_nodes)
    }

    fn validate_recursive(
        &self,
        depth: usize,
        total_nodes: &mut usize,
    ) -> Result<(), PostBootReadinessTriggerError> {
        if depth > MAX_POST_BOOT_READINESS_NESTING_DEPTH {
            return Err(PostBootReadinessTriggerError::NestingDepthExceeded {
                actual: depth,
                limit: MAX_POST_BOOT_READINESS_NESTING_DEPTH,
            });
        }
        *total_nodes = total_nodes.saturating_add(1);
        if *total_nodes > MAX_POST_BOOT_READINESS_TOTAL_NODES {
            return Err(PostBootReadinessTriggerError::TotalNodesExceeded {
                actual: *total_nodes,
                limit: MAX_POST_BOOT_READINESS_TOTAL_NODES,
            });
        }

        match self {
            Self::GuestMarker => Ok(()),
            Self::ConsolePattern {
                node,
                pattern,
                match_count,
            } => {
                if let Some(node) = node
                    && node.name.is_empty()
                {
                    return Err(PostBootReadinessTriggerError::EmptyNodeName);
                }
                if pattern.is_empty() {
                    return Err(PostBootReadinessTriggerError::EmptyConsolePattern);
                }
                if pattern.len() > MAX_POST_BOOT_READINESS_PATTERN_BYTES {
                    return Err(PostBootReadinessTriggerError::PatternTooLong {
                        actual: pattern.len(),
                        limit: MAX_POST_BOOT_READINESS_PATTERN_BYTES,
                    });
                }
                if *match_count == 0 {
                    return Err(PostBootReadinessTriggerError::ZeroMatchCount);
                }
                if *match_count > MAX_POST_BOOT_READINESS_MATCH_COUNT {
                    return Err(PostBootReadinessTriggerError::MatchCountExceeded {
                        actual: *match_count,
                        limit: MAX_POST_BOOT_READINESS_MATCH_COUNT,
                    });
                }
                Ok(())
            }
            Self::NetworkPortReady { node, port, .. } => {
                if node.name.is_empty() {
                    return Err(PostBootReadinessTriggerError::EmptyNodeName);
                }
                if *port == 0 {
                    return Err(PostBootReadinessTriggerError::ZeroPort);
                }
                Ok(())
            }
            Self::VirtualTimeHorizon { ticks } => {
                if *ticks == 0 {
                    return Err(PostBootReadinessTriggerError::ZeroVirtualTimeHorizon);
                }
                Ok(())
            }
            Self::AllOf(children) => {
                if children.is_empty() {
                    return Err(PostBootReadinessTriggerError::EmptyAllOf);
                }
                if children.len() > MAX_POST_BOOT_READINESS_ALL_OF_CHILDREN {
                    return Err(PostBootReadinessTriggerError::TooManyChildren {
                        actual: children.len(),
                        limit: MAX_POST_BOOT_READINESS_ALL_OF_CHILDREN,
                    });
                }
                for child in children {
                    child.validate_recursive(depth.saturating_add(1), total_nodes)?;
                }
                Ok(())
            }
        }
    }
}

/// Deterministic streaming evaluator for [`PostBootReadinessTrigger`].
///
/// Consumes canonical scheduler event-log entries and virtual-time frontiers
/// quantum by quantum without consulting host wall-clock time or external I/O.
#[derive(Clone, Debug)]
pub struct PostBootReadinessEvaluator {
    node: ReadinessEvalNode,
}

#[derive(Clone, Debug)]
enum ReadinessEvalNode {
    GuestMarker {
        expected_nodes: BTreeSet<NodeId>,
        setup_complete_nodes: BTreeSet<NodeId>,
    },
    ConsolePattern {
        node: Option<NodeId>,
        needle: Vec<u8>,
        required_matches: u32,
        observed_matches: u32,
        automata: BTreeMap<NodeId, ConsoleSubstringAutomaton>,
    },
    NetworkPortReady {
        node_mac: [u8; 6],
        port: u16,
        proto: ReadinessTransportProto,
        ready: bool,
    },
    VirtualTimeHorizon {
        ticks: u64,
        ready: bool,
    },
    AllOf {
        children: Vec<ReadinessEvalNode>,
    },
}

impl PostBootReadinessEvaluator {
    /// Builds a validated streaming evaluator for `trigger` over `expected_nodes`.
    ///
    /// # Errors
    ///
    /// Returns [`PostBootReadinessTriggerError`] when `trigger` fails
    /// [`PostBootReadinessTrigger::validate`].
    pub fn new(
        trigger: &PostBootReadinessTrigger,
        expected_nodes: BTreeSet<NodeId>,
    ) -> Result<Self, PostBootReadinessTriggerError> {
        trigger.validate()?;
        Ok(Self {
            node: ReadinessEvalNode::from_trigger(trigger, &expected_nodes),
        })
    }

    /// Feeds one completed quantum's virtual-time frontier and canonical
    /// event-log entries into the evaluator.
    pub fn observe_quantum(&mut self, frontier: VirtualTime, entries: &[SchedulerEventLogEntry]) {
        self.node.observe_quantum(frontier, entries);
    }

    /// Reports whether the configured readiness predicate has been satisfied.
    #[must_use]
    pub fn is_satisfied(&self) -> bool {
        self.node.is_satisfied()
    }
}

impl ReadinessEvalNode {
    fn from_trigger(trigger: &PostBootReadinessTrigger, expected_nodes: &BTreeSet<NodeId>) -> Self {
        match trigger {
            PostBootReadinessTrigger::GuestMarker => Self::GuestMarker {
                expected_nodes: expected_nodes.clone(),
                setup_complete_nodes: BTreeSet::new(),
            },
            PostBootReadinessTrigger::ConsolePattern {
                node,
                pattern,
                match_count,
            } => Self::ConsolePattern {
                node: node.clone(),
                needle: pattern.as_bytes().to_vec(),
                required_matches: *match_count,
                observed_matches: 0,
                automata: BTreeMap::new(),
            },
            PostBootReadinessTrigger::NetworkPortReady { node, port, proto } => {
                Self::NetworkPortReady {
                    node_mac: deterministic_node_mac(node),
                    port: *port,
                    proto: *proto,
                    ready: false,
                }
            }
            PostBootReadinessTrigger::VirtualTimeHorizon { ticks } => Self::VirtualTimeHorizon {
                ticks: *ticks,
                ready: false,
            },
            PostBootReadinessTrigger::AllOf(children) => Self::AllOf {
                children: children
                    .iter()
                    .map(|child| Self::from_trigger(child, expected_nodes))
                    .collect(),
            },
        }
    }

    fn observe_quantum(&mut self, frontier: VirtualTime, entries: &[SchedulerEventLogEntry]) {
        match self {
            Self::GuestMarker {
                expected_nodes,
                setup_complete_nodes,
            } => {
                for entry in entries {
                    match entry.payload() {
                        SchedulerEventLogPayload::Observable(
                            ObservableEventPayload::GuestMarker { node, marker, .. },
                        ) if marker.name == "lifecycle.setup_complete"
                            && expected_nodes.contains(node) =>
                        {
                            setup_complete_nodes.insert(node.clone());
                        }
                        SchedulerEventLogPayload::Observable(
                            ObservableEventPayload::GuestSemanticMarker { node, marker, .. },
                        ) if marker == "lifecycle.setup_complete"
                            && expected_nodes.contains(node) =>
                        {
                            setup_complete_nodes.insert(node.clone());
                        }
                        _ => {}
                    }
                }
            }
            Self::ConsolePattern {
                node,
                needle,
                required_matches,
                observed_matches,
                automata,
            } => {
                if *observed_matches >= *required_matches {
                    return;
                }
                for entry in entries {
                    let SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::ConsoleOutput {
                            node: event_node,
                            bytes,
                        },
                    ) = entry.payload()
                    else {
                        continue;
                    };
                    if node.as_ref().is_some_and(|expected| expected != event_node) {
                        continue;
                    }
                    let automaton = automata
                        .entry(event_node.clone())
                        .or_insert_with(|| ConsoleSubstringAutomaton::new(needle));
                    let matched = automaton.feed_count_matches(bytes);
                    *observed_matches = observed_matches.saturating_add(matched);
                    if *observed_matches >= *required_matches {
                        break;
                    }
                }
            }
            Self::NetworkPortReady {
                node_mac,
                port,
                proto,
                ready,
            } => {
                if *ready {
                    return;
                }
                for entry in entries {
                    let SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::NetworkDelivered { payload, .. },
                    ) = entry.payload()
                    else {
                        continue;
                    };
                    if ethernet_frame_proves_port_ready(payload, *node_mac, *port, *proto) {
                        *ready = true;
                        break;
                    }
                }
            }
            Self::VirtualTimeHorizon { ticks, ready } => {
                if frontier.ticks >= *ticks {
                    *ready = true;
                }
            }
            Self::AllOf { children } => {
                for child in children {
                    child.observe_quantum(frontier, entries);
                }
            }
        }
    }

    fn is_satisfied(&self) -> bool {
        match self {
            Self::GuestMarker {
                expected_nodes,
                setup_complete_nodes,
            } => !expected_nodes.is_empty() && setup_complete_nodes == expected_nodes,
            Self::ConsolePattern {
                required_matches,
                observed_matches,
                ..
            } => *observed_matches >= *required_matches,
            Self::NetworkPortReady { ready, .. } | Self::VirtualTimeHorizon { ready, .. } => *ready,
            Self::AllOf { children } => children.iter().all(Self::is_satisfied),
        }
    }
}

/// Returns `true` when `frame` is a well-formed Ethernet/IPv4 or Ethernet/IPv6
/// TCP/UDP frame emitted by `node_mac` from source `port` (excluding TCP RST).
fn ethernet_frame_proves_port_ready(
    frame: &[u8],
    node_mac: [u8; 6],
    port: u16,
    proto: ReadinessTransportProto,
) -> bool {
    if frame.len() < ETHERNET_HEADER_BYTES {
        return false;
    }
    let src_mac = &frame[6..12];
    if src_mac != node_mac.as_slice() {
        return false;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_offset = ETHERNET_HEADER_BYTES;
    if ethertype == ETHERTYPE_VLAN_8021Q {
        if frame.len() < l3_offset + 4 {
            return false;
        }
        ethertype = u16::from_be_bytes([frame[l3_offset + 2], frame[l3_offset + 3]]);
        l3_offset += 4;
    }

    let l3 = &frame[l3_offset..];
    let (ip_proto, l4) = match ethertype {
        ETHERTYPE_IPV4 => {
            if l3.len() < 20 || (l3[0] >> 4) != 4 {
                return false;
            }
            let ihl = usize::from(l3[0] & 0x0f).saturating_mul(4);
            if ihl < 20 || l3.len() < ihl {
                return false;
            }
            (l3[9], &l3[ihl..])
        }
        ETHERTYPE_IPV6 => {
            if l3.len() < 40 || (l3[0] >> 4) != 6 {
                return false;
            }
            (l3[6], &l3[40..])
        }
        _ => return false,
    };

    match proto {
        ReadinessTransportProto::Tcp => {
            if ip_proto != IP_PROTO_TCP || l4.len() < 14 {
                return false;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let tcp_flags = l4[13];
            src_port == port && (tcp_flags & TCP_FLAG_RST) == 0
        }
        ReadinessTransportProto::Udp => {
            if ip_proto != IP_PROTO_UDP || l4.len() < 8 {
                return false;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            src_port == port
        }
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::model::{Icount, MarkerId};
    use crate::scheduler::EventLog;
    use crate::trigger::ObservableEvent;

    fn node(name: &str) -> NodeId {
        NodeId {
            name: String::from(name),
        }
    }

    fn build_ipv4_frame(
        src_mac: [u8; 6],
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        tcp_flags: u8,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xff; 6]); // dst MAC
        frame.extend_from_slice(&src_mac); // src MAC
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        // 20-byte IPv4 header
        let mut ip = [0u8; 20];
        ip[0] = 0x45; // version 4, IHL 5 (20 bytes)
        ip[9] = ip_proto;
        frame.extend_from_slice(&ip);
        // L4 header
        if ip_proto == IP_PROTO_TCP {
            let mut tcp = [0u8; 20];
            tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
            tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = tcp_flags;
            frame.extend_from_slice(&tcp);
        } else {
            let mut udp = [0u8; 8];
            udp[0..2].copy_from_slice(&src_port.to_be_bytes());
            udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
            frame.extend_from_slice(&udp);
        }
        frame
    }

    #[test]
    fn guest_marker_is_default_and_matches_all_expected_nodes() {
        assert_eq!(
            PostBootReadinessTrigger::default(),
            PostBootReadinessTrigger::GuestMarker
        );
        let n0 = node("vm-0");
        let n1 = node("vm-1");
        let mut eval = PostBootReadinessEvaluator::new(
            &PostBootReadinessTrigger::GuestMarker,
            BTreeSet::from([n0.clone(), n1.clone()]),
        )
        .expect("valid guest marker trigger");
        assert!(!eval.is_satisfied());

        let mut log = EventLog::new();
        let a0 = log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount { retired: 10 },
                n0,
                MarkerId::from_name("lifecycle.setup_complete"),
            )])
            .expect("append n0 marker");
        eval.observe_quantum(VirtualTime { ticks: 10 }, &a0.entries);
        assert!(!eval.is_satisfied());

        let a1 = log
            .append_observable_events([ObservableEvent::guest_marker(
                Icount { retired: 20 },
                n1,
                MarkerId::from_name("lifecycle.setup_complete"),
            )])
            .expect("append n1 marker");
        eval.observe_quantum(VirtualTime { ticks: 20 }, &a1.entries);
        assert!(eval.is_satisfied());
    }

    #[test]
    fn console_pattern_handles_chunk_splits_and_match_counts() {
        let n0 = node("vm-0");
        let n1 = node("vm-1");
        let trigger = PostBootReadinessTrigger::ConsolePattern {
            node: Some(n0.clone()),
            pattern: String::from("READY"),
            match_count: 2,
        };
        let mut eval =
            PostBootReadinessEvaluator::new(&trigger, BTreeSet::from([n0.clone(), n1.clone()]))
                .expect("valid console trigger");
        let mut log = EventLog::new();

        // Wrong node must not count toward node-scoped match_count.
        let wrong = log
            .append_observable_events([ObservableEvent::console_output(
                VirtualTime { ticks: 5 },
                n1,
                b"READY READY".to_vec(),
            )])
            .expect("append n1 console");
        eval.observe_quantum(VirtualTime { ticks: 5 }, &wrong.entries);
        assert!(!eval.is_satisfied());

        // Split match 1 across two chunks on n0.
        let c1 = log
            .append_observable_events([ObservableEvent::console_output(
                VirtualTime { ticks: 10 },
                n0.clone(),
                b"booting RE".to_vec(),
            )])
            .expect("append chunk 1");
        eval.observe_quantum(VirtualTime { ticks: 10 }, &c1.entries);
        assert!(!eval.is_satisfied());

        let c2 = log
            .append_observable_events([ObservableEvent::console_output(
                VirtualTime { ticks: 20 },
                n0.clone(),
                b"ADY...REA".to_vec(),
            )])
            .expect("append chunk 2");
        eval.observe_quantum(VirtualTime { ticks: 20 }, &c2.entries);
        assert!(!eval.is_satisfied());

        let c3 = log
            .append_observable_events([ObservableEvent::console_output(
                VirtualTime { ticks: 30 },
                n0,
                b"DY!".to_vec(),
            )])
            .expect("append chunk 3");
        eval.observe_quantum(VirtualTime { ticks: 30 }, &c3.entries);
        assert!(eval.is_satisfied());
    }

    #[test]
    fn network_port_ready_observes_tcp_and_udp_and_ignores_tcp_rst() {
        let n0 = node("server");
        let n0_mac = deterministic_node_mac(&n0);
        let tcp_trigger = PostBootReadinessTrigger::NetworkPortReady {
            node: n0.clone(),
            port: 8080,
            proto: ReadinessTransportProto::Tcp,
        };
        let mut tcp_eval =
            PostBootReadinessEvaluator::new(&tcp_trigger, BTreeSet::from([n0.clone()]))
                .expect("valid tcp trigger");
        let mut log = EventLog::new();

        // TCP RST from server:8080 means port is closed -> must not satisfy.
        let rst = log
            .append_observable_events([ObservableEvent::network_delivered(
                VirtualTime { ticks: 10 },
                None,
                build_ipv4_frame(n0_mac, IP_PROTO_TCP, 8080, 44_000, TCP_FLAG_RST),
            )])
            .expect("append rst");
        tcp_eval.observe_quantum(VirtualTime { ticks: 10 }, &rst.entries);
        assert!(!tcp_eval.is_satisfied());

        // TCP SYN-ACK from server:8080 satisfies readiness.
        let syn_ack = log
            .append_observable_events([ObservableEvent::network_delivered(
                VirtualTime { ticks: 20 },
                None,
                build_ipv4_frame(n0_mac, IP_PROTO_TCP, 8080, 44_000, 0x12),
            )])
            .expect("append syn-ack");
        tcp_eval.observe_quantum(VirtualTime { ticks: 20 }, &syn_ack.entries);
        assert!(tcp_eval.is_satisfied());

        // UDP reply from server:5353 satisfies UDP readiness.
        let udp_trigger = PostBootReadinessTrigger::NetworkPortReady {
            node: n0.clone(),
            port: 5353,
            proto: ReadinessTransportProto::Udp,
        };
        let mut udp_eval = PostBootReadinessEvaluator::new(&udp_trigger, BTreeSet::from([n0]))
            .expect("valid udp trigger");
        let udp_pkt = log
            .append_observable_events([ObservableEvent::network_delivered(
                VirtualTime { ticks: 30 },
                None,
                build_ipv4_frame(n0_mac, IP_PROTO_UDP, 5353, 55_000, 0),
            )])
            .expect("append udp");
        udp_eval.observe_quantum(VirtualTime { ticks: 30 }, &udp_pkt.entries);
        assert!(udp_eval.is_satisfied());
    }

    #[test]
    fn virtual_time_horizon_and_all_of_evaluate_deterministically() {
        let n0 = node("vm-0");
        let trigger = PostBootReadinessTrigger::AllOf(vec![
            PostBootReadinessTrigger::ConsolePattern {
                node: None,
                pattern: String::from("db ready"),
                match_count: 1,
            },
            PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 1_000 },
        ]);
        let mut eval = PostBootReadinessEvaluator::new(&trigger, BTreeSet::from([n0.clone()]))
            .expect("valid all_of trigger");
        let mut log = EventLog::new();

        // Console matches at t=500, but virtual time horizon is not reached yet.
        let c = log
            .append_observable_events([ObservableEvent::console_output(
                VirtualTime { ticks: 500 },
                n0,
                b"db ready\n".to_vec(),
            )])
            .expect("append console");
        eval.observe_quantum(VirtualTime { ticks: 500 }, &c.entries);
        assert!(!eval.is_satisfied());

        // Reaching t=1000 satisfies both children.
        eval.observe_quantum(VirtualTime { ticks: 1_000 }, &[]);
        assert!(eval.is_satisfied());
    }

    #[test]
    fn validation_fails_closed_and_serde_roundtrips_all_variants() {
        assert_eq!(
            PostBootReadinessTrigger::ConsolePattern {
                node: None,
                pattern: String::new(),
                match_count: 1,
            }
            .validate(),
            Err(PostBootReadinessTriggerError::EmptyConsolePattern)
        );
        assert_eq!(
            PostBootReadinessTrigger::ConsolePattern {
                node: None,
                pattern: String::from("ok"),
                match_count: 0,
            }
            .validate(),
            Err(PostBootReadinessTriggerError::ZeroMatchCount)
        );
        assert_eq!(
            PostBootReadinessTrigger::NetworkPortReady {
                node: node("vm-0"),
                port: 0,
                proto: ReadinessTransportProto::Tcp,
            }
            .validate(),
            Err(PostBootReadinessTriggerError::ZeroPort)
        );
        assert_eq!(
            PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 0 }.validate(),
            Err(PostBootReadinessTriggerError::ZeroVirtualTimeHorizon)
        );
        assert_eq!(
            PostBootReadinessTrigger::AllOf(Vec::new()).validate(),
            Err(PostBootReadinessTriggerError::EmptyAllOf)
        );

        // Excessive nesting depth fails closed.
        let mut deep = PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 1 };
        for _ in 0..=MAX_POST_BOOT_READINESS_NESTING_DEPTH {
            deep = PostBootReadinessTrigger::AllOf(vec![deep]);
        }
        assert!(matches!(
            deep.validate(),
            Err(PostBootReadinessTriggerError::NestingDepthExceeded { .. })
        ));

        // JSON serde round-trip for every variant.
        let composite = PostBootReadinessTrigger::AllOf(vec![
            PostBootReadinessTrigger::GuestMarker,
            PostBootReadinessTrigger::ConsolePattern {
                node: Some(node("vm-0")),
                pattern: String::from("listening"),
                match_count: 2,
            },
            PostBootReadinessTrigger::NetworkPortReady {
                node: node("vm-0"),
                port: 5432,
                proto: ReadinessTransportProto::Tcp,
            },
            PostBootReadinessTrigger::VirtualTimeHorizon { ticks: 2_500 },
        ]);
        composite.validate().expect("composite trigger validates");
        let encoded = serde_json::to_string(&composite).expect("serialize trigger");
        let decoded: PostBootReadinessTrigger =
            serde_json::from_str(&encoded).expect("deserialize trigger");
        assert_eq!(decoded, composite);
    }
}
