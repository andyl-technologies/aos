//! Packet filter chains, nftables script generation, and network transition rules.
//!
//! Mirrors `Sandbox.Firewall` and `Sandbox.Net`. `aos-sbx-net` owns the single
//! table `inet aos_sbx`; every transaction is idempotent and default-deny.

use std::collections::BTreeMap;

use crate::addr::{Cidr, RESERVED, format_dotted, is_internet};
use crate::layout::interface;
use crate::spec::{Allow, Network, Proto, Target};

/// nftables table family and name.
pub const TABLE: &str = "inet aos_sbx";

/// Forward chain name (`e_<ID>`) for sandbox `id`.
#[must_use]
pub fn egress_chain(id: u64) -> String {
    format!("e_{id}")
}

/// Host-input chain name (`h_<ID>`) for sandbox `id`.
#[must_use]
pub fn host_chain(id: u64) -> String {
    format!("h_{id}")
}

/// Where the kernel routes a packet leaving a sandbox interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// Addressed to a host IP (input hook).
    Host,
    /// Forwarded out another sandbox's `sbx*` interface.
    Sandbox(u64),
    /// Forwarded out any non-sandbox interface.
    External,
}

/// Layer-4 transport protocol of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP packet.
    Tcp,
    /// UDP packet.
    Udp,
    /// Any other IPv4 protocol (e.g. ICMP).
    Other,
}

/// Packet arriving on a sandbox interface, as evaluated by the concrete firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    /// Packet source IPv4 address.
    pub source: u32,
    /// Packet destination IPv4 address.
    pub dest: u32,
    /// Layer-4 transport.
    pub transport: Transport,
    /// Destination port (meaningful for TCP/UDP).
    pub port: u32,
    /// Kernel route decision.
    pub route: Route,
    /// Whether conntrack classifies this packet as `established,related`.
    pub established: bool,
}

/// Single condition in a concrete nftables rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    /// `ip saddr != A`
    SourceNot(u32),
    /// `ct state established,related`
    Established,
    /// `oifname "sbxID"`
    ToSandbox(u64),
    /// `oifname "sbx*"`
    ToAnySandbox,
    /// `ip daddr A`
    DestIs(u32),
    /// `ip daddr A/N`
    DestIn(Cidr),
    /// `ip daddr != @reserved`
    DestInternet,
    /// `meta l4proto tcp` or `udp`
    Proto(Proto),
    /// `meta l4proto { tcp, udp }`
    AnyTransport,
    /// `th dport N`
    Port(u32),
}

/// Rule verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Accept the packet.
    Accept,
    /// Drop the packet.
    Drop,
}

impl Verdict {
    /// Canonical lowercase nftables keyword.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
        }
    }
}

/// One nftables rule: conjunction of [`Cond`]s leading to a [`Verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Conditions that must all match.
    pub conds: Vec<Cond>,
    /// Verdict when all conditions match.
    pub verdict: Verdict,
}

impl Cond {
    /// Evaluates whether this condition matches `packet`.
    #[must_use]
    pub fn holds(self, packet: &Packet) -> bool {
        match self {
            Self::SourceNot(addr) => packet.source != addr,
            Self::Established => packet.established,
            Self::ToSandbox(id) => packet.route == Route::Sandbox(id),
            Self::ToAnySandbox => matches!(packet.route, Route::Sandbox(_)),
            Self::DestIs(addr) => packet.dest == addr,
            Self::DestIn(range) => range.contains(packet.dest),
            Self::DestInternet => is_internet(packet.dest),
            Self::Proto(Proto::Tcp) => packet.transport == Transport::Tcp,
            Self::Proto(Proto::Udp) => packet.transport == Transport::Udp,
            Self::AnyTransport => packet.transport != Transport::Other,
            Self::Port(num) => packet.transport != Transport::Other && packet.port == num,
        }
    }

    /// Formats this condition as nftables rule syntax.
    #[must_use]
    pub fn print(self) -> String {
        match self {
            Self::SourceNot(addr) => format!("ip saddr != {}", format_dotted(addr)),
            Self::Established => "ct state established,related".to_string(),
            Self::ToSandbox(id) => format!("oifname \"{}\"", interface(id)),
            Self::ToAnySandbox => "oifname \"sbx*\"".to_string(),
            Self::DestIs(addr) => format!("ip daddr {}", format_dotted(addr)),
            Self::DestIn(range) => format!("ip daddr {}", range.format()),
            Self::DestInternet => "ip daddr != @reserved".to_string(),
            Self::Proto(Proto::Tcp) => "meta l4proto tcp".to_string(),
            Self::Proto(Proto::Udp) => "meta l4proto udp".to_string(),
            Self::AnyTransport => "meta l4proto { tcp, udp }".to_string(),
            Self::Port(num) => format!("th dport {num}"),
        }
    }
}

impl Rule {
    /// Returns whether every condition in this rule holds for `packet`.
    #[must_use]
    pub fn applies(&self, packet: &Packet) -> bool {
        self.conds.iter().all(|cond| cond.holds(packet))
    }

    /// Formats this rule as nftables rule syntax.
    #[must_use]
    pub fn print(&self) -> String {
        let mut parts: Vec<String> = self.conds.iter().map(|c| c.print()).collect();
        parts.push(self.verdict.as_str().to_string());
        parts.join(" ")
    }
}

/// Evaluates a rule chain in order, defaulting to [`Verdict::Drop`].
#[must_use]
pub fn eval(packet: &Packet, rules: &[Rule]) -> Verdict {
    for rule in rules {
        if rule.applies(packet) {
            return rule.verdict;
        }
    }
    Verdict::Drop
}

fn transport_conds(allow: &Allow) -> Vec<Cond> {
    match (allow.proto, allow.port) {
        (None, None) => Vec::new(),
        (None, Some(port)) => vec![Cond::AnyTransport, Cond::Port(port)],
        (Some(proto), None) => vec![Cond::Proto(proto)],
        (Some(proto), Some(port)) => vec![Cond::Proto(proto), Cond::Port(port)],
    }
}

fn peer_rule(peers: &BTreeMap<u64, u32>, allow: &Allow) -> Option<Rule> {
    match allow.target {
        Target::Sandbox(id) => peers.get(&id).map(|&addr| {
            let mut conds = vec![Cond::ToSandbox(id), Cond::DestIs(addr)];
            conds.extend(transport_conds(allow));
            Rule {
                conds,
                verdict: Verdict::Accept,
            }
        }),
        _ => None,
    }
}

fn range_rule(allow: &Allow) -> Option<Rule> {
    let head = match allow.target {
        Target::Cidr(range) => Cond::DestIn(range),
        Target::Internet => Cond::DestInternet,
        Target::Sandbox(_) => return None,
    };
    let mut conds = vec![head];
    conds.extend(transport_conds(allow));
    Some(Rule {
        conds,
        verdict: Verdict::Accept,
    })
}

/// Builds a sandbox's forward chain (`e_<ID>`).
///
/// When `network.proxy_only` is `true`, external CIDR and `internet` forwarding
/// rules are omitted so direct external packets drop in `from_sbx` and all
/// external egress must pass through `aos-net-proxy`.
#[must_use]
pub fn egress(address: u32, peers: &BTreeMap<u64, u32>, network: &Network) -> Vec<Rule> {
    let mut rules = vec![
        Rule {
            conds: vec![Cond::SourceNot(address)],
            verdict: Verdict::Drop,
        },
        Rule {
            conds: vec![Cond::Established],
            verdict: Verdict::Accept,
        },
    ];
    rules.extend(
        network
            .allow
            .iter()
            .filter_map(|allow| peer_rule(peers, allow)),
    );
    rules.push(Rule {
        conds: vec![Cond::ToAnySandbox],
        verdict: Verdict::Drop,
    });
    if !network.proxy_only {
        rules.extend(network.allow.iter().filter_map(range_rule));
    }
    rules
}

/// Builds a sandbox's host-input chain (`h_<ID>`).
#[must_use]
pub fn host_in(address: u32, gateway: u32, network: &Network) -> Vec<Rule> {
    let mut rules = vec![Rule {
        conds: vec![Cond::SourceNot(address)],
        verdict: Verdict::Drop,
    }];
    if network.dns {
        rules.push(Rule {
            conds: vec![Cond::DestIs(gateway), Cond::AnyTransport, Cond::Port(53)],
            verdict: Verdict::Accept,
        });
    }
    rules
}

/// Computes the concrete firewall verdict on `packet`.
#[must_use]
pub fn verdict(
    address: u32,
    gateway: u32,
    peers: &BTreeMap<u64, u32>,
    network: &Network,
    packet: &Packet,
) -> Verdict {
    match packet.route {
        Route::Host => eval(packet, &host_in(address, gateway, network)),
        Route::Sandbox(_) | Route::External => eval(packet, &egress(address, peers, network)),
    }
}

/// Renders the idempotent static header of `inet aos_sbx`.
#[must_use]
pub fn static_lines(subnet: Cidr) -> Vec<String> {
    let reserved_elems = RESERVED
        .iter()
        .map(|cidr| cidr.format())
        .collect::<Vec<_>>()
        .join(", ");

    vec![
        format!("add table {TABLE}"),
        format!("add set {TABLE} reserved {{ type ipv4_addr; flags interval; }}"),
        format!("flush set {TABLE} reserved"),
        format!("add element {TABLE} reserved {{ {reserved_elems} }}"),
        format!("add map {TABLE} egress {{ type ifname : verdict; }}"),
        format!("add map {TABLE} hostin {{ type ifname : verdict; }}"),
        format!("add chain {TABLE} forward {{ type filter hook forward priority filter; }}"),
        format!("add chain {TABLE} input {{ type filter hook input priority filter; }}"),
        format!("add chain {TABLE} output {{ type filter hook output priority filter; }}"),
        format!("add chain {TABLE} post {{ type nat hook postrouting priority srcnat; }}"),
        format!("add chain {TABLE} from_sbx"),
        format!("add chain {TABLE} to_sbx"),
        format!("add chain {TABLE} host_in"),
        format!("flush chain {TABLE} forward"),
        format!("flush chain {TABLE} input"),
        format!("flush chain {TABLE} output"),
        format!("flush chain {TABLE} post"),
        format!("flush chain {TABLE} from_sbx"),
        format!("flush chain {TABLE} to_sbx"),
        format!("flush chain {TABLE} host_in"),
        format!("add rule {TABLE} forward iifname \"sbx*\" jump from_sbx"),
        format!("add rule {TABLE} forward oifname \"sbx*\" jump to_sbx"),
        format!("add rule {TABLE} input iifname \"sbx*\" jump host_in"),
        format!("add rule {TABLE} output oifname \"sbx*\" jump to_sbx"),
        format!("add rule {TABLE} from_sbx meta nfproto ipv6 drop"),
        format!("add rule {TABLE} from_sbx iifname vmap @egress"),
        format!("add rule {TABLE} from_sbx drop"),
        format!("add rule {TABLE} to_sbx ct state established,related accept"),
        format!("add rule {TABLE} to_sbx drop"),
        format!("add rule {TABLE} host_in meta nfproto ipv6 drop"),
        format!("add rule {TABLE} host_in iifname vmap @hostin"),
        format!("add rule {TABLE} host_in drop"),
        format!(
            "add rule {TABLE} post ip saddr {} oifname != \"sbx*\" masquerade",
            subnet.format()
        ),
    ]
}

fn chain_lines(name: &str, rules: &[Rule]) -> Vec<String> {
    let mut lines = vec![
        format!("add chain {TABLE} {name}"),
        format!("flush chain {TABLE} {name}"),
    ];
    for rule in rules {
        lines.push(format!("add rule {TABLE} {name} {}", rule.print()));
    }
    lines
}

fn vmap_element(map: &str, id: u64, chain: &str) -> String {
    format!("{TABLE} {map} {{ \"{}\" : jump {chain} }}", interface(id))
}

/// Renders the atomic `nft -f -` transaction installing or replacing sandbox `id`'s chains.
#[must_use]
pub fn install(subnet: Cidr, id: u64, forward: &[Rule], host: &[Rule]) -> Vec<String> {
    install_with_proxy(subnet, id, forward, host, 0, None)
}

/// Renders the atomic `nft -f -` transaction installing or replacing sandbox `id`'s chains,
/// optionally:
/// - adding an `input` hook rule dropping non-`sbx*` TCP traffic to
///   `<gateway>:<net_proxy_port>` so non-sandbox interfaces cannot reach the
///   `SO_MARK`-authenticated proxy port, and
/// - appending a host-input rule in `h_<ID>` that stamps
///   `meta mark set (0x80000000 | id)` onto TCP connections targeting
///   `<gateway>:<net_proxy_port>` so `aos-net-proxy` can authenticate the caller
///   unforgeably via `getsockopt(SOL_SOCKET, SO_MARK)` with zero guest credentials.
#[must_use]
pub fn install_with_proxy(
    subnet: Cidr,
    id: u64,
    forward: &[Rule],
    host: &[Rule],
    gateway: u32,
    net_proxy_port: Option<u16>,
) -> Vec<String> {
    let e_chain = egress_chain(id);
    let h_chain = host_chain(id);
    let mut lines = static_lines(subnet);
    if let Some(port) = net_proxy_port {
        lines.push(format!(
            "add rule {TABLE} input iifname != \"sbx*\" ip daddr {} tcp dport {port} drop",
            format_dotted(gateway)
        ));
    }
    lines.extend(chain_lines(&e_chain, forward));
    lines.extend(chain_lines(&h_chain, host));
    if let Some(port) = net_proxy_port
        && let Some(mark) = crate::net_proxy::encode_so_mark(id)
    {
        lines.push(format!(
            "add rule {TABLE} {h_chain} ip daddr {} meta l4proto tcp th dport {port} meta mark set 0x{mark:08x} accept",
            format_dotted(gateway)
        ));
    }
    lines.push(format!(
        "add element {}",
        vmap_element("egress", id, &e_chain)
    ));
    lines.push(format!(
        "add element {}",
        vmap_element("hostin", id, &h_chain)
    ));
    lines
}

/// Renders the idempotent `nft -f -` transaction removing sandbox `id`'s chains.
#[must_use]
pub fn remove(subnet: Cidr, id: u64) -> Vec<String> {
    remove_with_proxy(subnet, id, 0, None)
}

/// Renders the idempotent `nft -f -` transaction removing sandbox `id`'s chains
/// while preserving the non-`sbx*` proxy-port drop rule in `input` when
/// `net_proxy_port` is configured.
#[must_use]
pub fn remove_with_proxy(
    subnet: Cidr,
    id: u64,
    gateway: u32,
    net_proxy_port: Option<u16>,
) -> Vec<String> {
    let e_chain = egress_chain(id);
    let h_chain = host_chain(id);
    let mut lines = static_lines(subnet);
    if let Some(port) = net_proxy_port {
        lines.push(format!(
            "add rule {TABLE} input iifname != \"sbx*\" ip daddr {} tcp dport {port} drop",
            format_dotted(gateway)
        ));
    }
    lines.extend(chain_lines(&e_chain, &[]));
    lines.extend(chain_lines(&h_chain, &[]));
    lines.push(format!(
        "add element {}",
        vmap_element("egress", id, &e_chain)
    ));
    lines.push(format!(
        "add element {}",
        vmap_element("hostin", id, &h_chain)
    ));
    lines.push(format!(
        "delete element {}",
        vmap_element("egress", id, &e_chain)
    ));
    lines.push(format!(
        "delete element {}",
        vmap_element("hostin", id, &h_chain)
    ));
    lines.push(format!("delete chain {TABLE} {e_chain}"));
    lines.push(format!("delete chain {TABLE} {h_chain}"));
    lines
}

// --- Abstract network model (`Sandbox.Net`) ---

/// Abstract destination in `Sandbox.Net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetDest {
    /// Host DNS stub resolver.
    Resolver,
    /// Same-owner sandbox peer.
    Peer(u64),
    /// External address.
    External(u64),
}

/// Abstract allow rule in `Sandbox.Net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetRule {
    /// Destination.
    pub dest: NetDest,
    /// Optional port (`None` matches any port).
    pub port: Option<u32>,
}

impl NetRule {
    /// Returns whether this abstract rule admits a packet to `(dest, port)`.
    #[must_use]
    pub fn allows(&self, dest: NetDest, port: u32) -> bool {
        self.dest == dest && (self.port.is_none() || self.port == Some(port))
    }
}

/// Renders an abstract spec `(dns, allow)` into its filtered rule chain.
#[must_use]
pub fn render_abstract(dns: bool, allow: &[NetRule], same_owner: &[u64]) -> Vec<NetRule> {
    let mut out = Vec::new();
    if dns {
        out.push(NetRule {
            dest: NetDest::Resolver,
            port: Some(53),
        });
    }
    for &rule in allow {
        match rule.dest {
            NetDest::Resolver => {}
            NetDest::Peer(id) => {
                if same_owner.contains(&id) {
                    out.push(rule);
                }
            }
            NetDest::External(_) => out.push(rule),
        }
    }
    out
}

/// Evaluates an abstract packet against an optional installed chain.
#[must_use]
pub fn verdict_abstract(
    assigned_address: u64,
    chain: Option<&[NetRule]>,
    source: u64,
    dest: NetDest,
    port: u32,
) -> bool {
    let Some(rules) = chain else {
        return false;
    };
    source == assigned_address && rules.iter().any(|rule| rule.allows(dest, port))
}

/// Abstract host network state for ordering checks (`Sandbox.Net.Host`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetHost {
    /// Installed nftables chain, if present.
    pub chain: Option<Vec<NetRule>>,
    /// Whether the veth link exists.
    pub link: bool,
    /// Whether conntrack flows may exist.
    pub flows: bool,
    /// Rules rendered from the spec on disk.
    pub spec: Vec<NetRule>,
}

/// Single step in the network install/update/teardown state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetStep {
    /// Install/replace chain.
    Install(Vec<NetRule>),
    /// Create veth link.
    CreateLink,
    /// Traffic creates conntrack entries.
    Traffic,
    /// Delete veth link.
    DeleteLink,
    /// Flush conntrack flows.
    ClearFlows,
    /// Remove chain.
    RemoveChain,
    /// Persist spec rules to disk.
    WriteSpec(Vec<NetRule>),
}

fn within_rules(rules: &[NetRule], allowed: &[NetRule]) -> bool {
    rules.iter().all(|rule| allowed.contains(rule))
}

impl NetStep {
    /// Applies one step, returning `None` if its ordering precondition fails.
    #[must_use]
    pub fn apply(&self, host: &NetHost) -> Option<NetHost> {
        let mut next = host.clone();
        match self {
            Self::Install(rules) => {
                if within_rules(rules, &host.spec) {
                    next.chain = Some(rules.clone());
                    Some(next)
                } else {
                    None
                }
            }
            Self::CreateLink => {
                if host.chain.is_some() {
                    next.link = true;
                    Some(next)
                } else {
                    None
                }
            }
            Self::Traffic => {
                if host.link {
                    next.flows = true;
                    Some(next)
                } else {
                    None
                }
            }
            Self::DeleteLink => {
                next.link = false;
                Some(next)
            }
            Self::ClearFlows => {
                if host.link {
                    None
                } else {
                    next.flows = false;
                    Some(next)
                }
            }
            Self::RemoveChain => {
                if host.link || host.flows {
                    None
                } else {
                    next.chain = None;
                    Some(next)
                }
            }
            Self::WriteSpec(rules) => {
                let current = host.chain.as_deref().unwrap_or(&[]);
                if within_rules(current, rules) {
                    next.spec = rules.clone();
                    Some(next)
                } else {
                    None
                }
            }
        }
    }
}

/// Runs a sequence of [`NetStep`]s, returning `None` if any precondition fails.
#[must_use]
pub fn run_net_steps(start: &NetHost, steps: &[NetStep]) -> Option<NetHost> {
    let mut state = start.clone();
    for step in steps {
        state = step.apply(&state)?;
    }
    Some(state)
}

/// Standard `up` sequence: install rules, then create interface.
#[must_use]
pub fn net_up_steps(rules: Vec<NetRule>) -> Vec<NetStep> {
    vec![NetStep::Install(rules), NetStep::CreateLink]
}

/// Standard `down` sequence: delete interface, clear flows, remove chain.
#[must_use]
pub fn net_down_steps() -> Vec<NetStep> {
    vec![
        NetStep::DeleteLink,
        NetStep::ClearFlows,
        NetStep::RemoveChain,
    ]
}

/// Widening sequence: persist spec on disk first, then widen filter.
#[must_use]
pub fn net_widen_steps(rules: Vec<NetRule>) -> Vec<NetStep> {
    vec![NetStep::WriteSpec(rules.clone()), NetStep::Install(rules)]
}

/// Narrowing sequence: narrow filter first, then persist spec on disk.
#[must_use]
pub fn net_narrow_steps(rules: Vec<NetRule>) -> Vec<NetStep> {
    vec![NetStep::Install(rules.clone()), NetStep::WriteSpec(rules)]
}

/// Abstract published host endpoint (`Sandbox.Net.Endpoint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// Whether the endpoint binds on loopback.
    pub loopback: bool,
    /// Host address identifier.
    pub address: u64,
    /// Host TCP port.
    pub port: u32,
}

/// Abstract publish permission check (`Sandbox.Net.mayPublish`).
#[must_use]
pub const fn may_publish_endpoint(admin: bool, endpoint: Endpoint) -> bool {
    admin || (endpoint.loopback && endpoint.port >= 1024)
}

/// Publishes `endpoint` for sandbox `id` unless already taken.
#[must_use]
pub fn publish_endpoint(
    published: &[(Endpoint, u64)],
    endpoint: Endpoint,
    id: u64,
) -> Option<Vec<(Endpoint, u64)>> {
    if published.iter().any(|(ep, _)| *ep == endpoint) {
        return None;
    }
    let mut next = Vec::with_capacity(published.len() + 1);
    next.push((endpoint, id));
    next.extend_from_slice(published);
    Some(next)
}

/// Removes all published endpoints belonging to sandbox `id`.
#[must_use]
pub fn unpublish_endpoints(published: &[(Endpoint, u64)], id: u64) -> Vec<(Endpoint, u64)> {
    published
        .iter()
        .copied()
        .filter(|(_, owner)| *owner != id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::parse_dotted;

    #[test]
    fn install_and_remove_with_proxy_block_non_sandbox_interfaces() {
        let subnet = Cidr::parse("10.207.0.0/24").unwrap();
        let gw = parse_dotted("10.207.0.1").unwrap();
        let addr = parse_dotted("10.207.0.5").unwrap();
        let net = Network::default();
        let forward = egress(addr, &BTreeMap::new(), &net);
        let host = host_in(addr, gw, &net);

        let with_proxy = install_with_proxy(subnet, 42, &forward, &host, gw, Some(3128));
        let expected_drop = "add rule inet aos_sbx input iifname != \"sbx*\" ip daddr 10.207.0.1 tcp dport 3128 drop";
        assert!(with_proxy.iter().any(|line| line == expected_drop));
        assert!(with_proxy.iter().any(|line| {
            line == "add rule inet aos_sbx h_42 ip daddr 10.207.0.1 meta l4proto tcp th dport 3128 meta mark set 0x8000002a accept"
        }));

        // Without proxy port, no non-sbx* drop rule is emitted.
        let without_proxy = install(subnet, 42, &forward, &host);
        assert!(
            !without_proxy
                .iter()
                .any(|line| line.contains("iifname != \"sbx*\""))
        );

        // Removing a sandbox while proxy is active preserves the non-sbx* drop rule.
        let rm_with_proxy = remove_with_proxy(subnet, 42, gw, Some(3128));
        assert!(rm_with_proxy.iter().any(|line| line == expected_drop));
    }

    #[test]
    fn proxy_only_omits_direct_external_forward_rules_while_keeping_dns_and_proxy() {
        let subnet = Cidr::parse("10.207.0.0/24").unwrap();
        let gw = parse_dotted("10.207.0.1").unwrap();
        let addr = parse_dotted("10.207.0.5").unwrap();
        let public_ip = parse_dotted("93.184.216.34").unwrap();
        let explicit_cidr = Cidr::parse("198.51.100.0/24").unwrap();
        let explicit_ip = parse_dotted("198.51.100.10").unwrap();
        let peers = BTreeMap::new();

        let allow = vec![
            Allow {
                target: Target::Internet,
                port: Some(443),
                proto: Some(Proto::Tcp),
            },
            Allow {
                target: Target::Cidr(explicit_cidr),
                port: Some(443),
                proto: Some(Proto::Tcp),
            },
        ];

        let direct_net = Network {
            dns: true,
            allow: allow.clone(),
            publish: Vec::new(),
            host_allowlist: vec!["github.com".to_string()],
            proxy_only: false,
        };
        let proxy_only_net = Network {
            proxy_only: true,
            ..direct_net.clone()
        };

        // Direct mode installs raw `e_42` internet & CIDR accept rules.
        let direct_forward = egress(addr, &peers, &direct_net);
        let direct_host = host_in(addr, gw, &direct_net);
        let direct_script =
            install_with_proxy(subnet, 42, &direct_forward, &direct_host, gw, Some(3128));
        assert!(direct_script.iter().any(|line| {
            line == "add rule inet aos_sbx e_42 ip daddr != @reserved meta l4proto tcp th dport 443 accept"
        }));
        assert!(direct_script.iter().any(|line| {
            line == "add rule inet aos_sbx e_42 ip daddr 198.51.100.0/24 meta l4proto tcp th dport 443 accept"
        }));

        // Proxy-only mode omits ALL direct external forward rules from `e_42`
        // while keeping gateway DNS (`:53`) and gateway proxy (`:3128`) in `h_42`.
        let proxy_forward = egress(addr, &peers, &proxy_only_net);
        let proxy_host = host_in(addr, gw, &proxy_only_net);
        let proxy_script =
            install_with_proxy(subnet, 42, &proxy_forward, &proxy_host, gw, Some(3128));
        assert!(
            !proxy_script
                .iter()
                .any(|line| line.contains("e_42 ip daddr != @reserved")),
            "proxy_only must omit direct internet forward rules"
        );
        assert!(
            !proxy_script
                .iter()
                .any(|line| line.contains("e_42 ip daddr 198.51.100.0/24")),
            "proxy_only must omit direct CIDR forward rules"
        );
        assert!(proxy_script.iter().any(|line| {
            line == "add rule inet aos_sbx h_42 ip daddr 10.207.0.1 meta l4proto { tcp, udp } th dport 53 accept"
        }));
        assert!(proxy_script.iter().any(|line| {
            line == "add rule inet aos_sbx h_42 ip daddr 10.207.0.1 meta l4proto tcp th dport 3128 meta mark set 0x8000002a accept"
        }));

        // Concrete packet verdicts confirm direct public & CIDR packets drop under proxy_only.
        let direct_internet_pkt = Packet {
            source: addr,
            dest: public_ip,
            transport: Transport::Tcp,
            port: 443,
            route: Route::External,
            established: false,
        };
        let direct_cidr_pkt = Packet {
            dest: explicit_ip,
            ..direct_internet_pkt
        };
        let dns_pkt = Packet {
            source: addr,
            dest: gw,
            transport: Transport::Udp,
            port: 53,
            route: Route::Host,
            established: false,
        };
        assert_eq!(
            verdict(addr, gw, &peers, &direct_net, &direct_internet_pkt),
            Verdict::Accept
        );
        assert_eq!(
            verdict(addr, gw, &peers, &proxy_only_net, &direct_internet_pkt),
            Verdict::Drop
        );
        assert_eq!(
            verdict(addr, gw, &peers, &proxy_only_net, &direct_cidr_pkt),
            Verdict::Drop
        );
        assert_eq!(
            verdict(addr, gw, &peers, &proxy_only_net, &dns_pkt),
            Verdict::Accept
        );
    }
}
