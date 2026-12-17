//! Host-side passive, bounded, deterministic L4/L7 network stream-tap observer.
//!
//! [`PassiveStreamTap`] observes raw Ethernet II frames (IPv4 and IPv6) passing
//! across simulated links without mutating packet bytes, consulting host wall
//! clocks, drawing OS entropy, or using `unsafe` code. It reassembles
//! directional TCP byte streams inside bounded per-flow buffers and feeds them
//! into pluggable L7 framing decoders:
//!
//! 1. **RFC 9113 HTTP/2** (client connection preface + 9-byte frame headers,
//!    including `GOAWAY`, `RST_STREAM`, and `WINDOW_UPDATE` parameters).
//! 2. **HTTP/1.x** (request lines, status lines, and `Content-Length` /
//!    `Transfer-Encoding` / `Connection` header summaries).
//! 3. **PostgreSQL pgwire v3** (startup / SSLRequest packets and frontend /
//!    backend 1-byte-tag + 4-byte-length messages).
//! 4. **Generic length-prefixed / Raft-style framing** (configurable 4-byte
//!    big-endian or little-endian length prefixes per port).
//!
//! Every emitted record is a [`FormalTraceEvent::NetStreamEventObserved`]
//! belonging to [`super::TraceChannel::NET_STREAM`]. Complete observer state (active
//! flows, TCP reassembly buffers, and L7 parser cursors) can be snapshotted and
//! restored deterministically via [`PassiveStreamTap::checkpoint`] and
//! [`PassiveStreamTap::restore`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::FormalTraceEvent;

/// Default maximum number of concurrent directional TCP flows tracked.
pub const DEFAULT_STREAM_TAP_MAX_FLOWS: usize = 256;

/// Default per-flow reassembly and L7 parsing buffer ceiling in bytes (64 KiB).
pub const DEFAULT_STREAM_TAP_MAX_REASSEMBLY_BYTES: usize = 64 * 1024;

/// Default maximum number of buffered out-of-order TCP segments per flow.
pub const DEFAULT_STREAM_TAP_MAX_OOO_SEGMENTS: usize = 32;

/// Default maximum UTF-8 byte length for emitted `detail` summary strings.
pub const DEFAULT_STREAM_TAP_MAX_DETAIL_BYTES: usize = 128;

/// Standard RFC 9113 HTTP/2 client connection preface (`24` bytes).
const HTTP2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Standard TCP flag bits.
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// Maximum IPv6 extension headers traversed before dropping a malformed frame.
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Endianness of a 4-byte generic length-prefixed framing header.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LengthPrefixEndianness {
    /// 4-byte big-endian unsigned integer (`u32::from_be_bytes`).
    #[default]
    BigEndian,
    /// 4-byte little-endian unsigned integer (`u32::from_le_bytes`).
    LittleEndian,
}

/// Configuration for generic 4-byte length-prefixed (for example Raft RPC) framing.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct LengthPrefixConfig {
    /// Byte order of the 4-byte length prefix.
    pub endianness: LengthPrefixEndianness,
    /// When `true`, the 4-byte prefix value includes the 4-byte header itself.
    pub includes_header_len: bool,
    /// Maximum admitted frame body size in bytes; larger values abort framing on
    /// that flow safely without allocating.
    pub max_frame_bytes: u32,
}

impl Default for LengthPrefixConfig {
    fn default() -> Self {
        Self {
            endianness: LengthPrefixEndianness::BigEndian,
            includes_header_len: false,
            max_frame_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Static memory bounds and port hints for [`PassiveStreamTap`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamTapConfig {
    /// Maximum concurrent directional TCP flows retained in the flow table.
    pub max_flows: usize,
    /// Maximum bytes buffered per directional flow across OOO segments and L7 state.
    pub max_reassembly_bytes_per_flow: usize,
    /// Maximum out-of-order TCP segments buffered per directional flow.
    pub max_ooo_segments_per_flow: usize,
    /// Maximum UTF-8 byte length of emitted `detail` summary strings.
    pub max_detail_bytes: usize,
    /// TCP ports treated as PostgreSQL pgwire v3 endpoints (default: `{5432}`).
    pub pgwire_ports: BTreeSet<u16>,
    /// TCP ports treated as HTTP/2 endpoints even without observing the client preface.
    pub http2_ports: BTreeSet<u16>,
    /// TCP ports treated as generic 4-byte length-prefixed / Raft endpoints.
    pub length_prefixed_ports: BTreeMap<u16, LengthPrefixConfig>,
}

impl Default for StreamTapConfig {
    fn default() -> Self {
        let mut pgwire_ports = BTreeSet::new();
        pgwire_ports.insert(5432);
        Self {
            max_flows: DEFAULT_STREAM_TAP_MAX_FLOWS,
            max_reassembly_bytes_per_flow: DEFAULT_STREAM_TAP_MAX_REASSEMBLY_BYTES,
            max_ooo_segments_per_flow: DEFAULT_STREAM_TAP_MAX_OOO_SEGMENTS,
            max_detail_bytes: DEFAULT_STREAM_TAP_MAX_DETAIL_BYTES,
            pgwire_ports,
            http2_ports: BTreeSet::new(),
            length_prefixed_ports: BTreeMap::new(),
        }
    }
}

/// Deterministic counters summarizing [`PassiveStreamTap`] activity and bounds enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamTapStats {
    /// Total Ethernet frames presented to [`PassiveStreamTap::observe_ethernet_frame`].
    pub frames_observed: u64,
    /// Frames rejected safely due to truncation, invalid IP/TCP header lengths, or bad bounds.
    pub malformed_frames: u64,
    /// Directional flows deterministically evicted when `max_flows` was reached.
    pub flows_evicted: u64,
    /// Segments or buffered bytes dropped due to per-flow reassembly caps.
    pub reassembly_drops: u64,
    /// Total [`FormalTraceEvent::NetStreamEventObserved`] records emitted.
    pub events_emitted: u64,
}

/// Canonical directional TCP flow identifier (`link_id`, 4-tuple).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FlowKey {
    /// Logical link identifier where the frame was tapped.
    pub link_id: String,
    /// Source IP address (IPv4 or IPv6).
    pub src_ip: IpAddr,
    /// Source TCP port.
    pub src_port: u16,
    /// Destination IP address (IPv4 or IPv6).
    pub dst_ip: IpAddr,
    /// Destination TCP port.
    pub dst_port: u16,
}

impl FlowKey {
    /// Returns the reverse directional flow key (`dst -> src` on the same link).
    #[must_use]
    pub fn reverse(&self) -> Self {
        Self {
            link_id: self.link_id.clone(),
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

/// Detected L7 protocol state machine attached to one directional TCP stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum L7Protocol {
    /// Not yet classified; inspecting leading stream bytes.
    Unknown,
    /// RFC 9113 HTTP/2 framing (`expect_preface = true` for client direction before preface).
    Http2 { expect_preface: bool },
    /// HTTP/1.0 or HTTP/1.1 request/response framing.
    Http1,
    /// PostgreSQL pgwire v3 framing (`is_frontend` selects frontend vs backend message tags).
    Pgwire {
        is_frontend: bool,
        awaiting_startup: bool,
    },
    /// Generic 4-byte length-prefixed / Raft-style framing.
    LengthPrefixed(LengthPrefixConfig),
    /// Unrecognized or aborted binary stream (stop buffering L7 payload bytes).
    Opaque,
}

/// Per-flow bounded TCP reassembly and L7 parser state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct FlowState {
    last_touch_seq: u64,
    next_seq: Option<u32>,
    ooo_segments: BTreeMap<u32, Vec<u8>>,
    ooo_bytes: usize,
    l7_protocol: L7Protocol,
    l7_buf: Vec<u8>,
    skip_bytes_remaining: usize,
    l7_frame_seq: u64,
}

impl FlowState {
    fn new(touch_seq: u64, initial_l7: L7Protocol) -> Self {
        Self {
            last_touch_seq: touch_seq,
            next_seq: None,
            ooo_segments: BTreeMap::new(),
            ooo_bytes: 0,
            l7_protocol: initial_l7,
            l7_buf: Vec::new(),
            skip_bytes_remaining: 0,
            l7_frame_seq: 0,
        }
    }
}

/// Serializable deterministic snapshot of a [`PassiveStreamTap`].
///
/// Capturing a checkpoint at packet `k` and restoring it before feeding
/// divergent branch suffixes guarantees bit-identical TCP reassembly, L7
/// parser state, and emitted [`FormalTraceEvent::NetStreamEventObserved`]
/// sequences compared to cold playback from packet `0`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StreamTapCheckpoint {
    config: StreamTapConfig,
    touch_counter: u64,
    stats: StreamTapStats,
    flows: BTreeMap<FlowKey, FlowState>,
}

/// Parsed L3/L4 TCP segment extracted from one raw Ethernet II frame.
struct ParsedTcpSegment<'a> {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
    window: u16,
    payload: &'a [u8],
}

/// Host-side passive, bounded, deterministic L4/L7 network stream-tap observer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassiveStreamTap {
    config: StreamTapConfig,
    touch_counter: u64,
    stats: StreamTapStats,
    flows: BTreeMap<FlowKey, FlowState>,
}

impl Default for PassiveStreamTap {
    fn default() -> Self {
        Self::new(StreamTapConfig::default())
    }
}

impl PassiveStreamTap {
    /// Constructs a new bounded passive stream tap using `config`.
    #[must_use]
    pub fn new(config: StreamTapConfig) -> Self {
        Self {
            config,
            touch_counter: 0,
            stats: StreamTapStats::default(),
            flows: BTreeMap::new(),
        }
    }

    /// Returns the active static bounds and port-hint configuration.
    #[must_use]
    pub const fn config(&self) -> &StreamTapConfig {
        &self.config
    }

    /// Returns cumulative deterministic counters for this stream tap.
    #[must_use]
    pub const fn stats(&self) -> StreamTapStats {
        self.stats
    }

    /// Returns the number of currently tracked directional TCP flows.
    #[must_use]
    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Captures an exact deterministic [`StreamTapCheckpoint`] for hot-fork or
    /// checkpoint/restore branching.
    #[must_use]
    pub fn checkpoint(&self) -> StreamTapCheckpoint {
        StreamTapCheckpoint {
            config: self.config.clone(),
            touch_counter: self.touch_counter,
            stats: self.stats,
            flows: self.flows.clone(),
        }
    }

    /// Restores exact flow-table, TCP reassembly, and L7 parser state from
    /// `checkpoint`.
    pub fn restore(&mut self, checkpoint: &StreamTapCheckpoint) {
        self.config = checkpoint.config.clone();
        self.touch_counter = checkpoint.touch_counter;
        self.stats = checkpoint.stats;
        self.flows = checkpoint.flows.clone();
    }

    /// Clears all active flow state and counters while preserving `config`.
    pub fn reset(&mut self) {
        self.touch_counter = 0;
        self.stats = StreamTapStats::default();
        self.flows.clear();
    }

    /// Passively observes one raw Ethernet II frame at `virtual_time_ticks` on
    /// `link_id` and returns all deterministic L4/L7
    /// [`FormalTraceEvent::NetStreamEventObserved`] records produced.
    ///
    /// Malformed, truncated, or non-TCP frames are rejected safely without
    /// panicking and never allocate unbounded memory.
    pub fn observe_ethernet_frame(
        &mut self,
        virtual_time_ticks: u64,
        link_id: &str,
        frame: &[u8],
    ) -> Vec<FormalTraceEvent> {
        self.stats.frames_observed = self.stats.frames_observed.saturating_add(1);

        let segment = match parse_ethernet_tcp(frame) {
            ParseOutcome::Tcp(seg) => seg,
            ParseOutcome::NonTcp => return Vec::new(),
            ParseOutcome::Malformed => {
                self.stats.malformed_frames = self.stats.malformed_frames.saturating_add(1);
                return Vec::new();
            }
        };

        let key = FlowKey {
            link_id: link_id.to_owned(),
            src_ip: segment.src_ip,
            src_port: segment.src_port,
            dst_ip: segment.dst_ip,
            dst_port: segment.dst_port,
        };

        self.touch_counter = self.touch_counter.saturating_add(1);
        let touch_seq = self.touch_counter;
        let initial_l7 = self.initial_l7_for_key(&key);

        if !self.flows.contains_key(&key) {
            if self.config.max_flows == 0 {
                return Vec::new();
            }
            if self.flows.len() >= self.config.max_flows {
                self.evict_lru_flow();
            }
            self.flows
                .insert(key.clone(), FlowState::new(touch_seq, initial_l7));
        }

        let mut events = Vec::new();
        let src_ip_str = segment.src_ip.to_string();
        let dst_ip_str = segment.dst_ip.to_string();

        // Emit L4 TCP control events.
        let syn = (segment.flags & TCP_SYN) != 0;
        let ack = (segment.flags & TCP_ACK) != 0;
        let fin = (segment.flags & TCP_FIN) != 0;
        let rst = (segment.flags & TCP_RST) != 0;

        if syn && !ack {
            events.push(self.make_event(
                virtual_time_ticks,
                link_id,
                &src_ip_str,
                segment.src_port,
                &dst_ip_str,
                segment.dst_port,
                "tcp",
                "syn",
                0,
                u64::from(segment.seq),
                0,
                u32::from(segment.flags),
                u32::from(segment.window),
                String::new(),
            ));
        } else if syn && ack {
            events.push(self.make_event(
                virtual_time_ticks,
                link_id,
                &src_ip_str,
                segment.src_port,
                &dst_ip_str,
                segment.dst_port,
                "tcp",
                "syn_ack",
                0,
                u64::from(segment.seq),
                0,
                u32::from(segment.flags),
                u32::from(segment.window),
                String::new(),
            ));
        }

        if fin {
            events.push(self.make_event(
                virtual_time_ticks,
                link_id,
                &src_ip_str,
                segment.src_port,
                &dst_ip_str,
                segment.dst_port,
                "tcp",
                "fin",
                0,
                u64::from(segment.seq),
                0,
                u32::from(segment.flags),
                u32::from(segment.window),
                String::new(),
            ));
        }

        if rst {
            events.push(self.make_event(
                virtual_time_ticks,
                link_id,
                &src_ip_str,
                segment.src_port,
                &dst_ip_str,
                segment.dst_port,
                "tcp",
                "rst",
                0,
                u64::from(segment.seq),
                0,
                u32::from(segment.flags),
                u32::from(segment.window),
                String::new(),
            ));
        }

        if segment.window == 0 && !rst {
            events.push(self.make_event(
                virtual_time_ticks,
                link_id,
                &src_ip_str,
                segment.src_port,
                &dst_ip_str,
                segment.dst_port,
                "tcp",
                "zero_window",
                0,
                u64::from(segment.seq),
                0,
                u32::from(segment.flags),
                0,
                String::from("win=0"),
            ));
        }

        let max_buf = self.config.max_reassembly_bytes_per_flow;
        let max_ooo = self.config.max_ooo_segments_per_flow;
        let max_detail = self.config.max_detail_bytes;
        let mut reassembly_drops = 0_u64;
        let mut mark_reverse_h2 = false;

        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_touch_seq = touch_seq;

            // Track initial TCP sequence coordinate from SYN or first payload.
            if syn {
                flow.next_seq = Some(segment.seq.wrapping_add(1));
                flow.ooo_segments.clear();
                flow.ooo_bytes = 0;
            }

            if !segment.payload.is_empty() && !rst {
                let expected = match flow.next_seq {
                    Some(seq) => seq,
                    None => {
                        flow.next_seq = Some(segment.seq);
                        segment.seq
                    }
                };

                let diff = segment.seq.wrapping_sub(expected) as i32;
                let payload_len_u32 = u32::try_from(segment.payload.len()).unwrap_or(u32::MAX);

                if diff == 0 {
                    append_ordered_bytes(flow, segment.payload, max_buf, &mut reassembly_drops);
                    flow.next_seq = Some(expected.wrapping_add(payload_len_u32));
                    drain_ooo_segments(flow, max_buf, &mut reassembly_drops);
                } else if diff < 0 {
                    // Segment begins prior to `next_seq`: retransmit or partial overlap.
                    events.push(build_event(
                        virtual_time_ticks,
                        link_id,
                        &src_ip_str,
                        segment.src_port,
                        &dst_ip_str,
                        segment.dst_port,
                        "tcp",
                        "retransmit",
                        0,
                        u64::from(segment.seq),
                        payload_len_u32,
                        u32::from(segment.flags),
                        0,
                        truncate_detail("retransmit_or_overlap", max_detail),
                    ));
                    let overlap = diff.unsigned_abs() as usize;
                    if overlap < segment.payload.len() {
                        let tail = &segment.payload[overlap..];
                        let tail_len_u32 = u32::try_from(tail.len()).unwrap_or(u32::MAX);
                        append_ordered_bytes(flow, tail, max_buf, &mut reassembly_drops);
                        flow.next_seq = Some(expected.wrapping_add(tail_len_u32));
                        drain_ooo_segments(flow, max_buf, &mut reassembly_drops);
                    }
                } else {
                    // Future segment: out-of-order / split segment arrival.
                    events.push(build_event(
                        virtual_time_ticks,
                        link_id,
                        &src_ip_str,
                        segment.src_port,
                        &dst_ip_str,
                        segment.dst_port,
                        "tcp",
                        "segment_split",
                        0,
                        u64::from(segment.seq),
                        payload_len_u32,
                        u32::from(segment.flags),
                        0,
                        truncate_detail("out_of_order", max_detail),
                    ));
                    buffer_ooo_segment(
                        flow,
                        segment.seq,
                        segment.payload,
                        max_ooo,
                        max_buf,
                        &mut reassembly_drops,
                    );
                }

                // Decode any newly available contiguous L7 frames/messages.
                let was_h2_preface = matches!(
                    flow.l7_protocol,
                    L7Protocol::Http2 {
                        expect_preface: true
                    } | L7Protocol::Unknown
                );
                let l7_events = decode_l7_stream(
                    flow,
                    virtual_time_ticks,
                    link_id,
                    &src_ip_str,
                    segment.src_port,
                    &dst_ip_str,
                    segment.dst_port,
                    max_detail,
                );
                if was_h2_preface
                    && matches!(
                        flow.l7_protocol,
                        L7Protocol::Http2 {
                            expect_preface: false
                        }
                    )
                {
                    mark_reverse_h2 = true;
                }
                events.extend(l7_events);
            }

            if fin && let Some(next) = flow.next_seq {
                flow.next_seq = Some(next.wrapping_add(1));
            }
        }

        if mark_reverse_h2 {
            let rev_key = key.reverse();
            if let Some(rev_flow) = self.flows.get_mut(&rev_key) {
                if rev_flow.l7_protocol == L7Protocol::Unknown {
                    rev_flow.l7_protocol = L7Protocol::Http2 {
                        expect_preface: false,
                    };
                }
            } else if self.config.max_flows > 0 {
                if self.flows.len() >= self.config.max_flows {
                    self.evict_lru_flow();
                }
                self.flows.insert(
                    rev_key,
                    FlowState::new(
                        touch_seq,
                        L7Protocol::Http2 {
                            expect_preface: false,
                        },
                    ),
                );
            }
        }

        self.stats.reassembly_drops = self.stats.reassembly_drops.saturating_add(reassembly_drops);
        self.stats.events_emitted = self
            .stats
            .events_emitted
            .saturating_add(u64::try_from(events.len()).unwrap_or(u64::MAX));
        events
    }

    fn initial_l7_for_key(&self, key: &FlowKey) -> L7Protocol {
        if let Some(cfg) = self
            .config
            .length_prefixed_ports
            .get(&key.dst_port)
            .or_else(|| self.config.length_prefixed_ports.get(&key.src_port))
        {
            return L7Protocol::LengthPrefixed(*cfg);
        }
        if self.config.pgwire_ports.contains(&key.dst_port) {
            return L7Protocol::Pgwire {
                is_frontend: true,
                awaiting_startup: true,
            };
        }
        if self.config.pgwire_ports.contains(&key.src_port) {
            return L7Protocol::Pgwire {
                is_frontend: false,
                awaiting_startup: false,
            };
        }
        if self.config.http2_ports.contains(&key.dst_port) {
            return L7Protocol::Http2 {
                expect_preface: true,
            };
        }
        if self.config.http2_ports.contains(&key.src_port) {
            return L7Protocol::Http2 {
                expect_preface: false,
            };
        }
        L7Protocol::Unknown
    }

    fn evict_lru_flow(&mut self) {
        let victim = self
            .flows
            .iter()
            .min_by(|(ka, va), (kb, vb)| {
                va.last_touch_seq
                    .cmp(&vb.last_touch_seq)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            self.flows.remove(&key);
            self.stats.flows_evicted = self.stats.flows_evicted.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event(
        &self,
        virtual_time_ticks: u64,
        link_id: &str,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        protocol: &str,
        event_kind: &str,
        stream_id: u32,
        seq_num: u64,
        length_bytes: u32,
        flags: u32,
        status_or_code: u32,
        detail: String,
    ) -> FormalTraceEvent {
        build_event(
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
            event_kind,
            stream_id,
            seq_num,
            length_bytes,
            flags,
            status_or_code,
            truncate_detail(&detail, self.config.max_detail_bytes),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_event(
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    protocol: &str,
    event_kind: &str,
    stream_id: u32,
    seq_num: u64,
    length_bytes: u32,
    flags: u32,
    status_or_code: u32,
    detail: String,
) -> FormalTraceEvent {
    FormalTraceEvent::NetStreamEventObserved {
        virtual_time_ticks,
        link_id: link_id.to_owned(),
        src_ip: src_ip.to_owned(),
        src_port,
        dst_ip: dst_ip.to_owned(),
        dst_port,
        protocol: protocol.to_owned(),
        event_kind: event_kind.to_owned(),
        stream_id,
        seq_num,
        length_bytes,
        flags,
        status_or_code,
        detail,
    }
}

fn truncate_detail(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

fn append_ordered_bytes(
    flow: &mut FlowState,
    mut bytes: &[u8],
    max_buf: usize,
    reassembly_drops: &mut u64,
) {
    if flow.skip_bytes_remaining > 0 {
        let skipped = flow.skip_bytes_remaining.min(bytes.len());
        flow.skip_bytes_remaining -= skipped;
        bytes = &bytes[skipped..];
    }
    if bytes.is_empty() || flow.l7_protocol == L7Protocol::Opaque {
        return;
    }
    let used = flow.l7_buf.len().saturating_add(flow.ooo_bytes);
    if used >= max_buf {
        *reassembly_drops = reassembly_drops.saturating_add(1);
        return;
    }
    let avail = max_buf - used;
    if bytes.len() > avail {
        flow.l7_buf.extend_from_slice(&bytes[..avail]);
        *reassembly_drops = reassembly_drops.saturating_add(1);
    } else {
        flow.l7_buf.extend_from_slice(bytes);
    }
}

fn buffer_ooo_segment(
    flow: &mut FlowState,
    seq: u32,
    payload: &[u8],
    max_ooo: usize,
    max_buf: usize,
    reassembly_drops: &mut u64,
) {
    if flow.ooo_segments.len() >= max_ooo && !flow.ooo_segments.contains_key(&seq) {
        *reassembly_drops = reassembly_drops.saturating_add(1);
        return;
    }
    let existing_len = flow.ooo_segments.get(&seq).map_or(0, Vec::len);
    let projected = flow
        .l7_buf
        .len()
        .saturating_add(flow.ooo_bytes.saturating_sub(existing_len))
        .saturating_add(payload.len());
    if projected > max_buf {
        *reassembly_drops = reassembly_drops.saturating_add(1);
        return;
    }
    flow.ooo_bytes = flow
        .ooo_bytes
        .saturating_sub(existing_len)
        .saturating_add(payload.len());
    flow.ooo_segments.insert(seq, payload.to_vec());
}

fn drain_ooo_segments(flow: &mut FlowState, max_buf: usize, reassembly_drops: &mut u64) {
    loop {
        let Some(expected) = flow.next_seq else {
            return;
        };
        // Find the buffered segment closest to `expected` under wrapping u32 arithmetic.
        let ready_key = flow
            .ooo_segments
            .keys()
            .copied()
            .find(|&seg_seq| (seg_seq.wrapping_sub(expected) as i32) <= 0);
        let Some(seg_seq) = ready_key else {
            return;
        };
        let Some(seg_data) = flow.ooo_segments.remove(&seg_seq) else {
            return;
        };
        flow.ooo_bytes = flow.ooo_bytes.saturating_sub(seg_data.len());

        let diff = seg_seq.wrapping_sub(expected) as i32;
        if diff == 0 {
            let len_u32 = u32::try_from(seg_data.len()).unwrap_or(u32::MAX);
            append_ordered_bytes(flow, &seg_data, max_buf, reassembly_drops);
            flow.next_seq = Some(expected.wrapping_add(len_u32));
        } else {
            let overlap = diff.unsigned_abs() as usize;
            if overlap < seg_data.len() {
                let tail = &seg_data[overlap..];
                let tail_len_u32 = u32::try_from(tail.len()).unwrap_or(u32::MAX);
                append_ordered_bytes(flow, tail, max_buf, reassembly_drops);
                flow.next_seq = Some(expected.wrapping_add(tail_len_u32));
            }
        }
    }
}

enum ParseOutcome<'a> {
    Tcp(ParsedTcpSegment<'a>),
    NonTcp,
    Malformed,
}

fn parse_ethernet_tcp(frame: &[u8]) -> ParseOutcome<'_> {
    if frame.len() < 14 {
        return ParseOutcome::Malformed;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14_usize;

    // Optional single 802.1Q VLAN tag.
    if ethertype == 0x8100 {
        if frame.len() < 18 {
            return ParseOutcome::Malformed;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        offset = 18;
    }

    let l3 = &frame[offset..];
    match ethertype {
        0x0800 => parse_ipv4_tcp(l3),
        0x86DD => parse_ipv6_tcp(l3),
        _ => ParseOutcome::NonTcp,
    }
}

fn parse_ipv4_tcp(ip: &[u8]) -> ParseOutcome<'_> {
    if ip.len() < 20 {
        return ParseOutcome::Malformed;
    }
    let version = ip[0] >> 4;
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if version != 4 || ihl < 20 || ihl > ip.len() {
        return ParseOutcome::Malformed;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl || total_len > ip.len() {
        return ParseOutcome::Malformed;
    }
    let proto = ip[9];
    if proto != 6 {
        return ParseOutcome::NonTcp;
    }
    let src_ip = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    parse_tcp_segment(src_ip, dst_ip, &ip[ihl..total_len])
}

fn parse_ipv6_tcp(ip: &[u8]) -> ParseOutcome<'_> {
    if ip.len() < 40 {
        return ParseOutcome::Malformed;
    }
    let version = ip[0] >> 4;
    if version != 6 {
        return ParseOutcome::Malformed;
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    let end = 40_usize.saturating_add(payload_len);
    if end > ip.len() {
        return ParseOutcome::Malformed;
    }

    let mut src_bytes = [0_u8; 16];
    let mut dst_bytes = [0_u8; 16];
    src_bytes.copy_from_slice(&ip[8..24]);
    dst_bytes.copy_from_slice(&ip[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut next_hdr = ip[6];
    let mut cursor = 40_usize;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_hdr {
            6 => return parse_tcp_segment(src_ip, dst_ip, &ip[cursor..end]),
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if cursor + 2 > end {
                    return ParseOutcome::Malformed;
                }
                let ext_next = ip[cursor];
                let ext_len = (usize::from(ip[cursor + 1]) + 1) * 8;
                if cursor + ext_len > end {
                    return ParseOutcome::Malformed;
                }
                next_hdr = ext_next;
                cursor += ext_len;
            }
            // Fragment header (44): fixed 8 bytes; ignore non-initial fragments.
            44 => {
                if cursor + 8 > end {
                    return ParseOutcome::Malformed;
                }
                let frag_off = u16::from_be_bytes([ip[cursor + 2], ip[cursor + 3]]) >> 3;
                if frag_off != 0 {
                    return ParseOutcome::NonTcp;
                }
                next_hdr = ip[cursor];
                cursor += 8;
            }
            _ => return ParseOutcome::NonTcp,
        }
    }

    ParseOutcome::NonTcp
}

fn parse_tcp_segment(src_ip: IpAddr, dst_ip: IpAddr, tcp: &[u8]) -> ParseOutcome<'_> {
    if tcp.len() < 20 {
        return ParseOutcome::Malformed;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || data_offset > tcp.len() {
        return ParseOutcome::Malformed;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let flags = tcp[13];
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    let payload = &tcp[data_offset..];

    ParseOutcome::Tcp(ParsedTcpSegment {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        flags,
        window,
        payload,
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_l7_stream(
    flow: &mut FlowState,
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    max_detail: usize,
) -> Vec<FormalTraceEvent> {
    if flow.l7_protocol == L7Protocol::Unknown {
        classify_unknown_stream(flow);
    }

    match flow.l7_protocol {
        L7Protocol::Http2 { .. } => decode_http2(
            flow,
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            max_detail,
        ),
        L7Protocol::Http1 => decode_http1(
            flow,
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            max_detail,
        ),
        L7Protocol::Pgwire { .. } => decode_pgwire(
            flow,
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            max_detail,
        ),
        L7Protocol::LengthPrefixed(cfg) => decode_length_prefixed(
            flow,
            cfg,
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            max_detail,
        ),
        L7Protocol::Unknown | L7Protocol::Opaque => Vec::new(),
    }
}

fn classify_unknown_stream(flow: &mut FlowState) {
    let buf = &flow.l7_buf;
    if buf.is_empty() {
        return;
    }

    // Check RFC 9113 HTTP/2 client connection preface (including partial prefix).
    let prefix_len = buf.len().min(HTTP2_CLIENT_PREFACE.len());
    if buf[..prefix_len] == HTTP2_CLIENT_PREFACE[..prefix_len] {
        if buf.len() >= HTTP2_CLIENT_PREFACE.len() {
            flow.l7_protocol = L7Protocol::Http2 {
                expect_preface: true,
            };
        }
        return;
    }

    // Check HTTP/1.x request method or response status prefix.
    if starts_with_http1_prefix(buf) {
        flow.l7_protocol = L7Protocol::Http1;
        return;
    }
    if could_be_http1_prefix(buf) && buf.len() < 12 {
        return;
    }

    // Check PostgreSQL v3 startup packet `(len >= 8, version == 0x0003_0000 or SSLRequest)`.
    if buf.len() >= 8 {
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let version = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if (8..=10_000).contains(&len) && (version == 0x0003_0000 || version == 80_877_103) {
            flow.l7_protocol = L7Protocol::Pgwire {
                is_frontend: true,
                awaiting_startup: true,
            };
            return;
        }
    } else {
        return;
    }

    // Unrecognized stream after enough leading bytes: stop buffering L7 bytes.
    if buf.len() >= 24 {
        flow.l7_protocol = L7Protocol::Opaque;
        flow.l7_buf.clear();
    }
}

const HTTP1_PREFIXES: [&[u8]; 10] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"HTTP/1.",
];

fn starts_with_http1_prefix(buf: &[u8]) -> bool {
    HTTP1_PREFIXES.iter().any(|prefix| buf.starts_with(prefix))
}

fn could_be_http1_prefix(buf: &[u8]) -> bool {
    HTTP1_PREFIXES
        .iter()
        .any(|prefix| prefix.starts_with(buf) || buf.starts_with(prefix))
}

#[allow(clippy::too_many_arguments)]
fn decode_http2(
    flow: &mut FlowState,
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    max_detail: usize,
) -> Vec<FormalTraceEvent> {
    let mut events = Vec::new();

    if let L7Protocol::Http2 {
        expect_preface: true,
    } = flow.l7_protocol
    {
        if flow.l7_buf.len() < HTTP2_CLIENT_PREFACE.len() {
            return events;
        }
        if flow.l7_buf.starts_with(HTTP2_CLIENT_PREFACE) {
            flow.l7_buf.drain(..HTTP2_CLIENT_PREFACE.len());
            flow.l7_protocol = L7Protocol::Http2 {
                expect_preface: false,
            };
            flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);
            events.push(build_event(
                virtual_time_ticks,
                link_id,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                "http2",
                "h2_preface",
                0,
                flow.l7_frame_seq,
                u32::try_from(HTTP2_CLIENT_PREFACE.len()).unwrap_or(24),
                0,
                0,
                truncate_detail("PRI * HTTP/2.0", max_detail),
            ));
        } else {
            flow.l7_protocol = L7Protocol::Opaque;
            flow.l7_buf.clear();
            return events;
        }
    }

    loop {
        if flow.l7_buf.len() < 9 {
            break;
        }
        let frame_len = (usize::from(flow.l7_buf[0]) << 16)
            | (usize::from(flow.l7_buf[1]) << 8)
            | usize::from(flow.l7_buf[2]);
        let frame_type = flow.l7_buf[3];
        let frame_flags = flow.l7_buf[4];
        let stream_id = u32::from_be_bytes([
            flow.l7_buf[5] & 0x7F,
            flow.l7_buf[6],
            flow.l7_buf[7],
            flow.l7_buf[8],
        ]);

        // For control frames carrying structured fields (RST_STREAM, GOAWAY,
        // WINDOW_UPDATE), wait until the small fixed payload is present.
        let need_payload_bytes = match frame_type {
            3 | 8 => frame_len.min(4),
            7 => frame_len.min(8),
            _ => 0,
        };
        if flow.l7_buf.len() < 9 + need_payload_bytes {
            break;
        }

        // Wait for the full frame if it fits inside our buffer; otherwise emit
        // immediately and stream-skip remaining payload bytes safely.
        let total_frame = 9_usize.saturating_add(frame_len);
        let payload_available = flow.l7_buf.len() >= total_frame;
        if !payload_available && frame_len <= 4096 {
            break;
        }

        let body = &flow.l7_buf[9..];
        let (status_or_code, detail) = match frame_type {
            0 => (0, String::from("DATA")),
            1 => (1, String::from("HEADERS")),
            2 => (2, String::from("PRIORITY")),
            3 => {
                let err = if body.len() >= 4 {
                    u32::from_be_bytes([body[0], body[1], body[2], body[3]])
                } else {
                    0
                };
                (err, format!("RST_STREAM err={err}"))
            }
            4 => (4, String::from("SETTINGS")),
            5 => (5, String::from("PUSH_PROMISE")),
            6 => (6, String::from("PING")),
            7 => {
                let (last_stream, err) = if body.len() >= 8 {
                    (
                        u32::from_be_bytes([body[0] & 0x7F, body[1], body[2], body[3]]),
                        u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                    )
                } else {
                    (0, 0)
                };
                (err, format!("GOAWAY last_stream={last_stream} err={err}"))
            }
            8 => {
                let inc = if body.len() >= 4 {
                    u32::from_be_bytes([body[0] & 0x7F, body[1], body[2], body[3]])
                } else {
                    0
                };
                (inc, format!("WINDOW_UPDATE inc={inc}"))
            }
            9 => (9, String::from("CONTINUATION")),
            other => (u32::from(other), format!("FRAME_TYPE_{other}")),
        };

        flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);
        events.push(build_event(
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            "http2",
            "h2_frame",
            stream_id,
            flow.l7_frame_seq,
            u32::try_from(frame_len).unwrap_or(u32::MAX),
            u32::from(frame_flags),
            status_or_code,
            truncate_detail(&detail, max_detail),
        ));

        if payload_available {
            flow.l7_buf.drain(..total_frame);
        } else {
            let remaining = total_frame.saturating_sub(flow.l7_buf.len());
            flow.l7_buf.clear();
            flow.skip_bytes_remaining = flow.skip_bytes_remaining.saturating_add(remaining);
            break;
        }
    }

    events
}

#[allow(clippy::too_many_arguments)]
fn decode_http1(
    flow: &mut FlowState,
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    max_detail: usize,
) -> Vec<FormalTraceEvent> {
    let mut events = Vec::new();

    while let Some(hdr_end) = find_crlf_crlf(&flow.l7_buf) {
        let header_bytes = &flow.l7_buf[..hdr_end];
        let header_text = String::from_utf8_lossy(header_bytes);
        let mut lines = header_text.split("\r\n");
        let Some(start_line) = lines.next() else {
            flow.l7_buf.drain(..hdr_end + 4);
            continue;
        };

        let mut content_length: usize = 0;
        let mut transfer_encoding: Option<String> = None;
        let mut connection: Option<String> = None;

        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let lower_name = name.trim().to_ascii_lowercase();
                let trimmed_val = value.trim();
                match lower_name.as_str() {
                    "content-length" => {
                        if let Ok(parsed) = trimmed_val.parse::<usize>() {
                            content_length = parsed;
                        }
                    }
                    "transfer-encoding" => {
                        transfer_encoding = Some(trimmed_val.to_ascii_lowercase());
                    }
                    "connection" => {
                        connection = Some(trimmed_val.to_ascii_lowercase());
                    }
                    _ => {}
                }
            }
        }

        let mut suffix = String::new();
        if let Some(te) = transfer_encoding {
            suffix.push_str(" te=");
            suffix.push_str(&te);
        }
        if let Some(conn) = connection {
            suffix.push_str(" conn=");
            suffix.push_str(&conn);
        }

        flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);

        if start_line.starts_with("HTTP/1.") {
            let mut parts = start_line.split_whitespace();
            let version = parts.next().unwrap_or("HTTP/1.1");
            let status_code = parts
                .next()
                .and_then(|code| code.parse::<u32>().ok())
                .unwrap_or(0);
            let detail = format!("{version} {status_code}{suffix}");
            events.push(build_event(
                virtual_time_ticks,
                link_id,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                "http1",
                "http1_response",
                0,
                flow.l7_frame_seq,
                u32::try_from(content_length).unwrap_or(u32::MAX),
                0,
                status_code,
                truncate_detail(&detail, max_detail),
            ));
        } else {
            let mut parts = start_line.split_whitespace();
            let method = parts.next().unwrap_or("UNKNOWN");
            let path = parts.next().unwrap_or("/");
            let detail = format!("{method} {path}{suffix}");
            events.push(build_event(
                virtual_time_ticks,
                link_id,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                "http1",
                "http1_request",
                0,
                flow.l7_frame_seq,
                u32::try_from(content_length).unwrap_or(u32::MAX),
                0,
                0,
                truncate_detail(&detail, max_detail),
            ));
        }

        // Consume header block + Content-Length body safely without unbounded buffering.
        flow.l7_buf.drain(..hdr_end + 4);
        if content_length > 0 {
            if flow.l7_buf.len() >= content_length {
                flow.l7_buf.drain(..content_length);
            } else {
                let remaining = content_length - flow.l7_buf.len();
                flow.l7_buf.clear();
                flow.skip_bytes_remaining = flow.skip_bytes_remaining.saturating_add(remaining);
                break;
            }
        }
    }

    events
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[allow(clippy::too_many_arguments)]
fn decode_pgwire(
    flow: &mut FlowState,
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    max_detail: usize,
) -> Vec<FormalTraceEvent> {
    let mut events = Vec::new();
    let (is_frontend, mut awaiting_startup) = match flow.l7_protocol {
        L7Protocol::Pgwire {
            is_frontend,
            awaiting_startup,
        } => (is_frontend, awaiting_startup),
        _ => return events,
    };

    if awaiting_startup {
        if flow.l7_buf.len() < 8 {
            return events;
        }
        let len = usize::try_from(u32::from_be_bytes([
            flow.l7_buf[0],
            flow.l7_buf[1],
            flow.l7_buf[2],
            flow.l7_buf[3],
        ]))
        .unwrap_or(0);
        let version = u32::from_be_bytes([
            flow.l7_buf[4],
            flow.l7_buf[5],
            flow.l7_buf[6],
            flow.l7_buf[7],
        ]);
        if (8..=10_000).contains(&len) && (version == 0x0003_0000 || version == 80_877_103) {
            if flow.l7_buf.len() < len {
                return events;
            }
            let detail = if version == 80_877_103 {
                "ssl_request"
            } else {
                "startup_v3"
            };
            flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);
            events.push(build_event(
                virtual_time_ticks,
                link_id,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                "pgwire",
                "pgwire_startup",
                0,
                flow.l7_frame_seq,
                u32::try_from(len).unwrap_or(u32::MAX),
                0,
                version,
                truncate_detail(detail, max_detail),
            ));
            flow.l7_buf.drain(..len);
            if version == 0x0003_0000 {
                awaiting_startup = false;
                flow.l7_protocol = L7Protocol::Pgwire {
                    is_frontend,
                    awaiting_startup: false,
                };
            }
        } else {
            // Stream may have been tapped mid-connection after startup.
            awaiting_startup = false;
            flow.l7_protocol = L7Protocol::Pgwire {
                is_frontend,
                awaiting_startup: false,
            };
        }
    }

    if awaiting_startup {
        return events;
    }

    loop {
        if flow.l7_buf.len() < 5 {
            break;
        }
        let tag = flow.l7_buf[0];
        let msg_len = usize::try_from(u32::from_be_bytes([
            flow.l7_buf[1],
            flow.l7_buf[2],
            flow.l7_buf[3],
            flow.l7_buf[4],
        ]))
        .unwrap_or(0);
        if msg_len < 4 {
            flow.l7_protocol = L7Protocol::Opaque;
            flow.l7_buf.clear();
            break;
        }

        let total_len = 1_usize.saturating_add(msg_len);
        let full_available = flow.l7_buf.len() >= total_len;
        if !full_available && msg_len <= 4096 {
            break;
        }

        let body_end = total_len.min(flow.l7_buf.len());
        let body = &flow.l7_buf[5..body_end];
        let msg_name = pgwire_tag_name(is_frontend, tag);
        let detail = pgwire_message_detail(is_frontend, tag, msg_name, body);

        flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);
        events.push(build_event(
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            "pgwire",
            "pgwire_message",
            0,
            flow.l7_frame_seq,
            u32::try_from(msg_len).unwrap_or(u32::MAX),
            0,
            u32::from(tag),
            truncate_detail(&detail, max_detail),
        ));

        if full_available {
            flow.l7_buf.drain(..total_len);
        } else {
            let remaining = total_len.saturating_sub(flow.l7_buf.len());
            flow.l7_buf.clear();
            flow.skip_bytes_remaining = flow.skip_bytes_remaining.saturating_add(remaining);
            break;
        }
    }

    events
}

fn pgwire_tag_name(is_frontend: bool, tag: u8) -> &'static str {
    if is_frontend {
        match tag {
            b'Q' => "Query",
            b'P' => "Parse",
            b'B' => "Bind",
            b'E' => "Execute",
            b'S' => "Sync",
            b'D' => "Describe",
            b'C' => "Close",
            b'H' => "Flush",
            b'X' => "Terminate",
            _ => "FrontendMsg",
        }
    } else {
        match tag {
            b'Z' => "ReadyForQuery",
            b'C' => "CommandComplete",
            b'E' => "ErrorResponse",
            b'N' => "NoticeResponse",
            b'T' => "RowDescription",
            b'D' => "DataRow",
            b'R' => "Authentication",
            b'S' => "ParameterStatus",
            b'K' => "BackendKeyData",
            b'1' => "ParseComplete",
            b'2' => "BindComplete",
            b'3' => "CloseComplete",
            b'n' => "NoData",
            _ => "BackendMsg",
        }
    }
}

fn pgwire_message_detail(is_frontend: bool, tag: u8, name: &str, body: &[u8]) -> String {
    if !is_frontend && tag == b'C' {
        // CommandComplete carries a NUL-terminated command tag (e.g. "SELECT 1\0").
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        let cmd_tag = String::from_utf8_lossy(&body[..end]);
        if !cmd_tag.is_empty() {
            return format!("{name}:{cmd_tag}");
        }
    } else if !is_frontend && tag == b'E' {
        // ErrorResponse carries NUL-terminated `field_type + value` pairs; extract SQLSTATE ('C').
        let mut cursor = 0_usize;
        while cursor < body.len() {
            let field_type = body[cursor];
            if field_type == 0 {
                break;
            }
            cursor += 1;
            let rel_end = body[cursor..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(body.len() - cursor);
            let value = &body[cursor..cursor + rel_end];
            if field_type == b'C' {
                let code = String::from_utf8_lossy(value);
                return format!("{name}:sqlstate={code}");
            }
            cursor = cursor.saturating_add(rel_end).saturating_add(1);
        }
    } else if !is_frontend && tag == b'Z' && !body.is_empty() {
        let tx_status = char::from(body[0]);
        return format!("{name}:tx={tx_status}");
    }
    name.to_owned()
}

#[allow(clippy::too_many_arguments)]
fn decode_length_prefixed(
    flow: &mut FlowState,
    cfg: LengthPrefixConfig,
    virtual_time_ticks: u64,
    link_id: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    max_detail: usize,
) -> Vec<FormalTraceEvent> {
    let mut events = Vec::new();
    let endian_label = match cfg.endianness {
        LengthPrefixEndianness::BigEndian => "be32",
        LengthPrefixEndianness::LittleEndian => "le32",
    };

    loop {
        if flow.l7_buf.len() < 4 {
            break;
        }
        let raw_len = match cfg.endianness {
            LengthPrefixEndianness::BigEndian => u32::from_be_bytes([
                flow.l7_buf[0],
                flow.l7_buf[1],
                flow.l7_buf[2],
                flow.l7_buf[3],
            ]),
            LengthPrefixEndianness::LittleEndian => u32::from_le_bytes([
                flow.l7_buf[0],
                flow.l7_buf[1],
                flow.l7_buf[2],
                flow.l7_buf[3],
            ]),
        };

        let body_len_u32 = if cfg.includes_header_len {
            let Some(sub) = raw_len.checked_sub(4) else {
                flow.l7_protocol = L7Protocol::Opaque;
                flow.l7_buf.clear();
                break;
            };
            sub
        } else {
            raw_len
        };

        if body_len_u32 > cfg.max_frame_bytes {
            flow.l7_protocol = L7Protocol::Opaque;
            flow.l7_buf.clear();
            break;
        }

        let body_len = usize::try_from(body_len_u32).unwrap_or(usize::MAX);
        let total_len = 4_usize.saturating_add(body_len);
        let full_available = flow.l7_buf.len() >= total_len;
        if !full_available && body_len <= 4096 {
            break;
        }

        flow.l7_frame_seq = flow.l7_frame_seq.saturating_add(1);
        events.push(build_event(
            virtual_time_ticks,
            link_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            "length_prefixed",
            "length_prefixed_frame",
            0,
            flow.l7_frame_seq,
            body_len_u32,
            0,
            0,
            truncate_detail(endian_label, max_detail),
        ));

        if full_available {
            flow.l7_buf.drain(..total_len);
        } else {
            let remaining = total_len.saturating_sub(flow.l7_buf.len());
            flow.l7_buf.clear();
            flow.skip_bytes_remaining = flow.skip_bytes_remaining.saturating_add(remaining);
            break;
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TraceChannel;

    fn build_ipv4_tcp_frame(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let ip_total_len = (20 + tcp_len) as u16;
        let mut frame = Vec::with_capacity(14 + ip_total_len as usize);

        // Ethernet II header (dst mac, src mac, EtherType IPv4)
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&0x0800_u16.to_be_bytes());

        // IPv4 header (20 bytes)
        frame.push(0x45); // version=4, ihl=5
        frame.push(0);
        frame.extend_from_slice(&ip_total_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.push(64); // TTL
        frame.push(6); // TCP
        frame.extend_from_slice(&[0, 0]); // checksum (not checked passively)
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);

        // TCP header (20 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0_u32.to_be_bytes()); // ack
        frame.push(5 << 4); // data offset = 5 (20 bytes)
        frame.push(flags);
        frame.extend_from_slice(&window.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]); // checksum + urg ptr

        frame.extend_from_slice(payload);
        frame
    }

    fn build_ipv6_tcp_frame(
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        seq: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = (20 + payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + 40 + tcp_len as usize);

        // Ethernet II header (EtherType IPv6)
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&0x86DD_u16.to_be_bytes());

        // IPv6 header (40 bytes)
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&tcp_len.to_be_bytes());
        frame.push(6); // Next Header = TCP
        frame.push(64); // Hop Limit
        frame.extend_from_slice(&src_ip.octets());
        frame.extend_from_slice(&dst_ip.octets());

        // TCP header (20 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0_u32.to_be_bytes());
        frame.push(5 << 4);
        frame.push(flags);
        frame.extend_from_slice(&window.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);

        frame.extend_from_slice(payload);
        frame
    }

    fn build_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn tcp_lifecycle_ipv4_ipv6_zero_window_and_retransmit() {
        let mut tap = PassiveStreamTap::default();

        // IPv4 3-way handshake, zero-window, retransmit, FIN, RST
        let syn = build_ipv4_tcp_frame(
            [10, 0, 0, 1],
            40000,
            [10, 0, 0, 2],
            8080,
            100,
            TCP_SYN,
            65535,
            &[],
        );
        let syn_ack = build_ipv4_tcp_frame(
            [10, 0, 0, 2],
            8080,
            [10, 0, 0, 1],
            40000,
            500,
            TCP_SYN | TCP_ACK,
            65535,
            &[],
        );
        let zwin = build_ipv4_tcp_frame(
            [10, 0, 0, 2],
            8080,
            [10, 0, 0, 1],
            40000,
            501,
            TCP_ACK,
            0,
            &[],
        );
        let fin = build_ipv4_tcp_frame(
            [10, 0, 0, 1],
            40000,
            [10, 0, 0, 2],
            8080,
            101,
            TCP_FIN | TCP_ACK,
            1024,
            &[],
        );
        let rst = build_ipv4_tcp_frame(
            [10, 0, 0, 2],
            8080,
            [10, 0, 0, 1],
            40000,
            501,
            TCP_RST,
            0,
            &[],
        );

        let e_syn = tap.observe_ethernet_frame(10, "lan-0", &syn);
        assert_eq!(e_syn.len(), 1);
        assert_eq!(e_syn[0].channel(), TraceChannel::NET_STREAM);
        assert!(matches!(
            &e_syn[0],
            FormalTraceEvent::NetStreamEventObserved {
                protocol,
                event_kind,
                src_ip,
                dst_port: 8080,
                ..
            } if protocol == "tcp" && event_kind == "syn" && src_ip == "10.0.0.1"
        ));

        let e_sa = tap.observe_ethernet_frame(20, "lan-0", &syn_ack);
        assert!(matches!(
            &e_sa[0],
            FormalTraceEvent::NetStreamEventObserved { event_kind, .. } if event_kind == "syn_ack"
        ));

        let e_zw = tap.observe_ethernet_frame(30, "lan-0", &zwin);
        assert!(matches!(
            &e_zw[0],
            FormalTraceEvent::NetStreamEventObserved { event_kind, .. } if event_kind == "zero_window"
        ));

        let e_fin = tap.observe_ethernet_frame(40, "lan-0", &fin);
        assert!(matches!(
            &e_fin[0],
            FormalTraceEvent::NetStreamEventObserved { event_kind, .. } if event_kind == "fin"
        ));

        let e_rst = tap.observe_ethernet_frame(50, "lan-0", &rst);
        assert_eq!(e_rst.len(), 1);
        assert!(matches!(
            &e_rst[0],
            FormalTraceEvent::NetStreamEventObserved { event_kind, .. } if event_kind == "rst"
        ));

        // IPv6 SYN works identically.
        let v6_syn = build_ipv6_tcp_frame(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            50000,
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            443,
            900,
            TCP_SYN,
            32768,
            &[],
        );
        let e_v6 = tap.observe_ethernet_frame(60, "lan-v6", &v6_syn);
        assert_eq!(e_v6.len(), 1);
        assert!(matches!(
            &e_v6[0],
            FormalTraceEvent::NetStreamEventObserved {
                src_ip,
                dst_ip,
                event_kind,
                ..
            } if src_ip == "fd00::1" && dst_ip == "fd00::2" && event_kind == "syn"
        ));
    }

    #[test]
    fn http2_split_across_segments_and_out_of_order_reassembly() {
        let mut tap = PassiveStreamTap::default();

        // Construct an HTTP/2 client stream: preface + HEADERS + DATA + RST_STREAM + GOAWAY.
        let mut stream = Vec::new();
        stream.extend_from_slice(HTTP2_CLIENT_PREFACE);
        stream.extend_from_slice(&build_h2_frame(1, 0x04, 1, b"\x82\x86\x84")); // HEADERS (END_HEADERS)
        stream.extend_from_slice(&build_h2_frame(0, 0x01, 1, b"hello-h2")); // DATA (END_STREAM)
        stream.extend_from_slice(&build_h2_frame(3, 0x00, 3, &8_u32.to_be_bytes())); // RST_STREAM CANCEL(8)
        let mut goaway_payload = Vec::new();
        goaway_payload.extend_from_slice(&3_u32.to_be_bytes());
        goaway_payload.extend_from_slice(&2_u32.to_be_bytes()); // INTERNAL_ERROR(2)
        stream.extend_from_slice(&build_h2_frame(7, 0x00, 0, &goaway_payload));

        let syn = build_ipv4_tcp_frame(
            [10, 1, 0, 1],
            41000,
            [10, 1, 0, 2],
            8443,
            1000,
            TCP_SYN,
            65535,
            &[],
        );
        let _ = tap.observe_ethernet_frame(1, "h2-link", &syn);

        // Split into small chunks and deliberately deliver chunks 2 & 3 out-of-order!
        let chunks: Vec<(u32, &[u8])> = stream
            .chunks(11)
            .enumerate()
            .map(|(i, c)| (1001 + (i * 11) as u32, c))
            .collect();

        let mut all_events = Vec::new();
        let mut delivery_order: Vec<usize> = (0..chunks.len()).collect();
        delivery_order.swap(1, 2);

        for (step, &idx) in delivery_order.iter().enumerate() {
            let (seq, bytes) = chunks[idx];
            let frame = build_ipv4_tcp_frame(
                [10, 1, 0, 1],
                41000,
                [10, 1, 0, 2],
                8443,
                seq,
                TCP_ACK,
                65535,
                bytes,
            );
            all_events.extend(tap.observe_ethernet_frame(10 + step as u64, "h2-link", &frame));
        }

        // Duplicate retransmit of chunk 0 triggers a `retransmit` event without duplicating L7 frames.
        let dup = build_ipv4_tcp_frame(
            [10, 1, 0, 1],
            41000,
            [10, 1, 0, 2],
            8443,
            chunks[0].0,
            TCP_ACK,
            65535,
            chunks[0].1,
        );
        all_events.extend(tap.observe_ethernet_frame(999, "h2-link", &dup));

        let h2_kinds: Vec<(&str, u32, u32, &str)> = all_events
            .iter()
            .filter_map(|ev| match ev {
                FormalTraceEvent::NetStreamEventObserved {
                    protocol,
                    event_kind,
                    stream_id,
                    status_or_code,
                    detail,
                    ..
                } if protocol == "http2" => Some((
                    event_kind.as_str(),
                    *stream_id,
                    *status_or_code,
                    detail.as_str(),
                )),
                _ => None,
            })
            .collect();

        assert_eq!(
            h2_kinds,
            vec![
                ("h2_preface", 0, 0, "PRI * HTTP/2.0"),
                ("h2_frame", 1, 1, "HEADERS"),
                ("h2_frame", 1, 0, "DATA"),
                ("h2_frame", 3, 8, "RST_STREAM err=8"),
                ("h2_frame", 0, 2, "GOAWAY last_stream=3 err=2"),
            ]
        );

        assert!(all_events.iter().any(|ev| matches!(
            ev,
            FormalTraceEvent::NetStreamEventObserved { protocol, event_kind, .. }
                if protocol == "tcp" && event_kind == "segment_split"
        )));
        assert!(all_events.iter().any(|ev| matches!(
            ev,
            FormalTraceEvent::NetStreamEventObserved { protocol, event_kind, .. }
                if protocol == "tcp" && event_kind == "retransmit"
        )));
    }

    #[test]
    fn http1_split_request_and_response_decoding() {
        let mut tap = PassiveStreamTap::default();

        let req_bytes = b"POST /api/v1/tx HTTP/1.1\r\nHost: node-a\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhelloGET /health HTTP/1.1\r\nHost: node-a\r\n\r\n";
        let resp_bytes = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n";

        let mut req_events = Vec::new();
        let mut seq = 10_u32;
        for chunk in req_bytes.chunks(13) {
            let f = build_ipv4_tcp_frame(
                [10, 0, 1, 1],
                42000,
                [10, 0, 1, 2],
                80,
                seq,
                TCP_ACK,
                65535,
                chunk,
            );
            seq = seq.wrapping_add(chunk.len() as u32);
            req_events.extend(tap.observe_ethernet_frame(100, "http-link", &f));
        }

        let mut resp_events = Vec::new();
        let mut rseq = 500_u32;
        for chunk in resp_bytes.chunks(11) {
            let f = build_ipv4_tcp_frame(
                [10, 0, 1, 2],
                80,
                [10, 0, 1, 1],
                42000,
                rseq,
                TCP_ACK,
                65535,
                chunk,
            );
            rseq = rseq.wrapping_add(chunk.len() as u32);
            resp_events.extend(tap.observe_ethernet_frame(200, "http-link", &f));
        }

        assert_eq!(req_events.len(), 2);
        assert!(matches!(
            &req_events[0],
            FormalTraceEvent::NetStreamEventObserved {
                protocol,
                event_kind,
                length_bytes: 5,
                detail,
                ..
            } if protocol == "http1" && event_kind == "http1_request" && detail.contains("POST /api/v1/tx")
        ));
        assert!(matches!(
            &req_events[1],
            FormalTraceEvent::NetStreamEventObserved {
                event_kind,
                detail,
                ..
            } if event_kind == "http1_request" && detail.contains("GET /health")
        ));

        assert_eq!(resp_events.len(), 2);
        assert!(matches!(
            &resp_events[0],
            FormalTraceEvent::NetStreamEventObserved {
                protocol,
                event_kind,
                status_or_code: 201,
                length_bytes: 2,
                ..
            } if protocol == "http1" && event_kind == "http1_response"
        ));
        assert!(matches!(
            &resp_events[1],
            FormalTraceEvent::NetStreamEventObserved {
                event_kind,
                status_or_code: 503,
                detail,
                ..
            } if event_kind == "http1_response" && detail.contains("conn=close")
        ));
    }

    #[test]
    fn pgwire_query_command_complete_ready_and_error_decoding() {
        let mut tap = PassiveStreamTap::default();

        // Client -> Postgres (port 5432): Startup v3 + Query("SELECT 1\0")
        let mut client_stream = Vec::new();
        let startup_body = b"user\0postgres\0\0";
        let startup_len = (8 + startup_body.len()) as u32;
        client_stream.extend_from_slice(&startup_len.to_be_bytes());
        client_stream.extend_from_slice(&0x0003_0000_u32.to_be_bytes());
        client_stream.extend_from_slice(startup_body);

        let query_sql = b"SELECT 1\0";
        client_stream.push(b'Q');
        client_stream.extend_from_slice(&((4 + query_sql.len()) as u32).to_be_bytes());
        client_stream.extend_from_slice(query_sql);

        let mut c_events = Vec::new();
        let mut cseq = 1_u32;
        for chunk in client_stream.chunks(7) {
            let f = build_ipv4_tcp_frame(
                [10, 2, 0, 1],
                45000,
                [10, 2, 0, 2],
                5432,
                cseq,
                TCP_ACK,
                65535,
                chunk,
            );
            cseq = cseq.wrapping_add(chunk.len() as u32);
            c_events.extend(tap.observe_ethernet_frame(10, "pg-link", &f));
        }

        assert_eq!(c_events.len(), 2);
        assert!(matches!(
            &c_events[0],
            FormalTraceEvent::NetStreamEventObserved { protocol, event_kind, detail, .. }
                if protocol == "pgwire" && event_kind == "pgwire_startup" && detail == "startup_v3"
        ));
        assert!(matches!(
            &c_events[1],
            FormalTraceEvent::NetStreamEventObserved { event_kind, status_or_code, detail, .. }
                if event_kind == "pgwire_message" && *status_or_code == u32::from(b'Q') && detail == "Query"
        ));

        // Postgres (port 5432) -> Client: CommandComplete("SELECT 1") + ReadyForQuery('I') + ErrorResponse(SQLSTATE 40001)
        let mut srv_stream = Vec::new();
        let cc = b"SELECT 1\0";
        srv_stream.push(b'C');
        srv_stream.extend_from_slice(&((4 + cc.len()) as u32).to_be_bytes());
        srv_stream.extend_from_slice(cc);

        srv_stream.push(b'Z');
        srv_stream.extend_from_slice(&5_u32.to_be_bytes());
        srv_stream.push(b'I');

        let err_body = b"SERROR\0C40001\0Mserialization failure\0\0";
        srv_stream.push(b'E');
        srv_stream.extend_from_slice(&((4 + err_body.len()) as u32).to_be_bytes());
        srv_stream.extend_from_slice(err_body);

        let mut s_events = Vec::new();
        let mut sseq = 100_u32;
        for chunk in srv_stream.chunks(9) {
            let f = build_ipv4_tcp_frame(
                [10, 2, 0, 2],
                5432,
                [10, 2, 0, 1],
                45000,
                sseq,
                TCP_ACK,
                65535,
                chunk,
            );
            sseq = sseq.wrapping_add(chunk.len() as u32);
            s_events.extend(tap.observe_ethernet_frame(20, "pg-link", &f));
        }

        assert_eq!(s_events.len(), 3);
        assert!(matches!(
            &s_events[0],
            FormalTraceEvent::NetStreamEventObserved { detail, .. } if detail == "CommandComplete:SELECT 1"
        ));
        assert!(matches!(
            &s_events[1],
            FormalTraceEvent::NetStreamEventObserved { detail, .. } if detail == "ReadyForQuery:tx=I"
        ));
        assert!(matches!(
            &s_events[2],
            FormalTraceEvent::NetStreamEventObserved { detail, .. } if detail == "ErrorResponse:sqlstate=40001"
        ));
    }

    #[test]
    fn length_prefixed_raft_framing_and_bounded_malformed_safety() {
        let mut cfg = StreamTapConfig {
            max_flows: 2,
            max_reassembly_bytes_per_flow: 32,
            max_ooo_segments_per_flow: 2,
            ..StreamTapConfig::default()
        };
        cfg.length_prefixed_ports.insert(
            7000,
            LengthPrefixConfig {
                endianness: LengthPrefixEndianness::BigEndian,
                includes_header_len: false,
                max_frame_bytes: 1024,
            },
        );
        let mut tap = PassiveStreamTap::new(cfg);

        // Two Raft-style length-prefixed frames split across TCP segments.
        let mut raft_bytes = Vec::new();
        raft_bytes.extend_from_slice(&6_u32.to_be_bytes());
        raft_bytes.extend_from_slice(b"append");
        raft_bytes.extend_from_slice(&4_u32.to_be_bytes());
        raft_bytes.extend_from_slice(b"vote");

        let f1 = build_ipv4_tcp_frame(
            [10, 3, 0, 1],
            51000,
            [10, 3, 0, 2],
            7000,
            1,
            TCP_ACK,
            4096,
            &raft_bytes[..7],
        );
        let f2 = build_ipv4_tcp_frame(
            [10, 3, 0, 1],
            51000,
            [10, 3, 0, 2],
            7000,
            8,
            TCP_ACK,
            4096,
            &raft_bytes[7..],
        );
        let mut raft_ev = tap.observe_ethernet_frame(1, "raft", &f1);
        raft_ev.extend(tap.observe_ethernet_frame(2, "raft", &f2));
        assert_eq!(raft_ev.len(), 2);
        assert!(matches!(
            &raft_ev[0],
            FormalTraceEvent::NetStreamEventObserved { protocol, event_kind, length_bytes: 6, .. }
                if protocol == "length_prefixed" && event_kind == "length_prefixed_frame"
        ));
        assert!(matches!(
            &raft_ev[1],
            FormalTraceEvent::NetStreamEventObserved {
                length_bytes: 4,
                ..
            }
        ));

        // Trigger bounded flow eviction (`max_flows = 2`): add two more distinct flows.
        let f_b = build_ipv4_tcp_frame(
            [10, 3, 0, 1],
            51001,
            [10, 3, 0, 2],
            7000,
            1,
            TCP_SYN,
            4096,
            &[],
        );
        let f_c = build_ipv4_tcp_frame(
            [10, 3, 0, 1],
            51002,
            [10, 3, 0, 2],
            7000,
            1,
            TCP_SYN,
            4096,
            &[],
        );
        let _ = tap.observe_ethernet_frame(3, "raft", &f_b);
        let _ = tap.observe_ethernet_frame(4, "raft", &f_c);
        assert_eq!(tap.active_flow_count(), 2);
        assert_eq!(tap.stats().flows_evicted, 1);

        // Adversarial/malformed/truncated frames never panic and increment malformed counter.
        let _ = tap.observe_ethernet_frame(5, "raft", &[]);
        let _ = tap.observe_ethernet_frame(6, "raft", &[0_u8; 10]);
        let _ = tap.observe_ethernet_frame(
            7,
            "raft",
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00, 0x45],
        );
        assert_eq!(tap.stats().malformed_frames, 3);
    }

    #[test]
    fn checkpoint_restore_determinism_matches_cold_playback() {
        // Split an HTTP/2 stream mid-frame at packet k, checkpoint, branch A vs branch B.
        let mut prefix_bytes = Vec::new();
        prefix_bytes.extend_from_slice(HTTP2_CLIENT_PREFACE);
        let headers = build_h2_frame(1, 0x04, 1, b"\x82\x86\x84");
        prefix_bytes.extend_from_slice(&headers[..6]); // split mid-9-byte header!

        let mut suffix_a = headers[6..].to_vec();
        suffix_a.extend_from_slice(&build_h2_frame(0, 0x01, 1, b"branch-A-data"));

        let mut suffix_b = headers[6..].to_vec();
        suffix_b.extend_from_slice(&build_h2_frame(3, 0x00, 1, &8_u32.to_be_bytes()));

        let syn = build_ipv4_tcp_frame(
            [10, 4, 0, 1],
            49000,
            [10, 4, 0, 2],
            8080,
            100,
            TCP_SYN,
            65535,
            &[],
        );
        let pfx_frame = build_ipv4_tcp_frame(
            [10, 4, 0, 1],
            49000,
            [10, 4, 0, 2],
            8080,
            101,
            TCP_ACK,
            65535,
            &prefix_bytes,
        );
        let next_seq = 101 + prefix_bytes.len() as u32;
        let frame_a = build_ipv4_tcp_frame(
            [10, 4, 0, 1],
            49000,
            [10, 4, 0, 2],
            8080,
            next_seq,
            TCP_ACK,
            65535,
            &suffix_a,
        );
        let frame_b = build_ipv4_tcp_frame(
            [10, 4, 0, 1],
            49000,
            [10, 4, 0, 2],
            8080,
            next_seq,
            TCP_ACK,
            65535,
            &suffix_b,
        );

        // Hot path: prefix -> checkpoint -> branch A -> restore -> branch B.
        let mut hot = PassiveStreamTap::default();
        let _ = hot.observe_ethernet_frame(1, "lan", &syn);
        let _ = hot.observe_ethernet_frame(2, "lan", &pfx_frame);
        let cp = hot.checkpoint();
        let hot_a = hot.observe_ethernet_frame(3, "lan", &frame_a);
        hot.restore(&cp);
        let hot_b = hot.observe_ethernet_frame(3, "lan", &frame_b);

        // Cold path A & Cold path B from genesis.
        let mut cold_a = PassiveStreamTap::default();
        let _ = cold_a.observe_ethernet_frame(1, "lan", &syn);
        let _ = cold_a.observe_ethernet_frame(2, "lan", &pfx_frame);
        let cold_a_events = cold_a.observe_ethernet_frame(3, "lan", &frame_a);

        let mut cold_b = PassiveStreamTap::default();
        let _ = cold_b.observe_ethernet_frame(1, "lan", &syn);
        let _ = cold_b.observe_ethernet_frame(2, "lan", &pfx_frame);
        let cold_b_events = cold_b.observe_ethernet_frame(3, "lan", &frame_b);

        assert_eq!(hot_a, cold_a_events);
        assert_eq!(hot_b, cold_b_events);
        assert_eq!(hot.stats(), cold_b.stats());
        assert_ne!(hot_a, hot_b);
    }
}
