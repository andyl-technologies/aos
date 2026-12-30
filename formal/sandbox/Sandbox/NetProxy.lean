import Sandbox.Addr
import Sandbox.Spec
import Sandbox.Nesting

/-!
# Shared host network proxy (`aos-net-proxy`)

Specifies the multi-tenant host network trust boundary shared across all local
sandboxes for both general `HTTP`/`HTTPS CONNECT` egress and hash-verified
content-addressed fetches (Nix FODs, Bazel `RemoteAsset/FetchBlob`, OCI/NAR
blobs).

Core guarantees proved below:

* **Credential-free `SO_MARK` attribution** (`soMark_roundtrip`,
  `soMark_unmarked_denied`, `soMark_low_denied`, `soMark_decode_injective`):
  `inet aos_sbx` stamps `0x80000000 + sandboxId` on SYN packets arriving on
  `sbx<ID>`, copied onto accepted TCP sockets by `net.ipv4.tcp_fwmark_accept=1`.
  Unmarked host sockets (`mark = 0` or high bit clear) always fail closed, and
  decoding is injective on valid sandbox IDs (`< 2^31`).
* **Hostname allowlists & monotonic attenuation** (`hostPattern_within_sound`,
  `hostPatternsAttenuated_sound`): exact (`github.com`) and suffix-wildcard
  (`*.crates.io`) rules refine monotonically across nested sandboxes.
* **IPv4, IPv4-mapped IPv6, and IPv6 SSRF exclusion** (`ipv4Mapped_equiv`,
  `internet_excludes_reserved_v4`, `internet_excludes_reserved_mapped`,
  `sandbox_target_denied_on_proxy`, `ipv6_disabled_denies_native_v6`):
  `Target.internet` excludes all nine `Addr.reserved` IPv4 ranges both directly
  and when wrapped as `::ffff:a.b.c.d`; `Target.sandbox` is never routable
  through the host proxy; native IPv6 is denied unless explicitly enabled and
  strictly global unicast (`2000::/3`, excluding loopback, ULA, link-local,
  documentation, and NAT64 prefixes).
* **Monotonic proxy network attenuation & taint non-interference**
  (`attenuateProxyNetwork_refines_parent`, `non_eligible_always_offline`,
  `disallowed_or_offline_parent_offline`, `proxy_strips_publish_and_peers`,
  `tainted_strips_internet`): proxy egress never exceeds the parent sandbox's
  `Spec.Network`, always strips `publish` and `Target.sandbox`, and strips
  unconstrained `Target.internet` for `private/*` domains.
* **Gated `CONNECT` + TLS SNI verification** (`connect_denied_when_disabled`,
  `connect_denied_when_offline`, `connect_requires_sni_match`,
  `connect_tainted_denied_without_explicit_cidr`): `CONNECT` tunnels fail closed
  when disabled, offline, or tainted without explicit CIDR rules, and require
  observed TLS `ClientHello` SNI to match the `CONNECT` host when SNI checking
  is enabled.
* **Content-addressed fetch hygiene & CAS/singleflight isolation**
  (`no_https_to_http_downgrade`, `dns_disabled_denies_hostname`,
  `tainted_arbitrary_url_denied`, `mirrorByHash_url_independent`,
  `cacheOnly_url_independent`, `cas_domain_non_interference`,
  `cas_commit_requires_digest_match`, `singleflight_domain_and_policy_isolated`).
-/

namespace Sandbox.NetProxy

open Addr Spec Nesting

/-! ## Credential-free `SO_MARK` attribution -/

/-- High-bit sentinel distinguishing sandbox-marked TCP sockets from unmarked
host traffic (`0x8000_0000`). -/
def soMarkSentinel : Nat := 2147483648

/-- Upper bound (`2^32`) of the 32-bit Linux `SO_MARK` field. -/
def soMarkLimit : Nat := 4294967296

/-- Encodes a monotonic `sandboxId` into its 32-bit `SO_MARK` value, refusing
IDs that would overflow the 31-bit payload. -/
def encodeSoMark? (sandboxId : Nat) : Option Nat :=
  if sandboxId < soMarkSentinel then some (soMarkSentinel + sandboxId) else none

/-- Decodes a 32-bit `SO_MARK` returned by `getsockopt(SO_MARK)`, rejecting
unmarked (`0`) or low-bit-only values. -/
def decodeSoMark? (mark : Nat) : Option Nat :=
  if soMarkSentinel ≤ mark && mark < soMarkLimit then some (mark - soMarkSentinel) else none

theorem soMark_roundtrip {id : Nat} (h : id < soMarkSentinel) :
    (encodeSoMark? id).bind decodeSoMark? = some id := by
  unfold encodeSoMark? decodeSoMark? soMarkSentinel soMarkLimit at *
  simp [h]
  omega

theorem soMark_unmarked_denied : decodeSoMark? 0 = none := by
  decide

theorem soMark_low_denied {mark : Nat} (h : mark < soMarkSentinel) :
    decodeSoMark? mark = none := by
  unfold decodeSoMark?
  have hnot : ¬(soMarkSentinel ≤ mark) := by omega
  simp [hnot]

theorem soMark_decode_injective {m1 m2 id : Nat}
    (h1 : decodeSoMark? m1 = some id) (h2 : decodeSoMark? m2 = some id) :
    m1 = m2 := by
  unfold decodeSoMark? at h1 h2
  split at h1
  · rename_i hc1
    split at h2
    · rename_i hc2
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc1 hc2
      simp only [Option.some.injEq] at h1 h2
      omega
    · simp at h2
  · simp at h1

/-! ## Hostname allowlist patterns -/

/-- Lowercases an ASCII uppercase character; leaves other characters unchanged. -/
def asciiLowerChar (c : Char) : Char :=
  if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

/-- Lowercases ASCII letters in a hostname string. -/
def asciiLower (s : String) : String :=
  String.ofList (s.toList.map asciiLowerChar)

/-- Whether a character is valid inside a normalized DNS hostname label. -/
def validHostChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('0' ≤ c && c ≤ '9') || c == '-' || c == '.'

/-- Whether a normalized lowercase hostname is syntactically valid (non-empty,
no leading/trailing/empty labels, `<= 253` bytes, safe ASCII characters only). -/
def validHostname (raw : String) : Bool :=
  let s := asciiLower raw
  let cs := s.toList
  !cs.isEmpty &&
    decide (cs.length ≤ 253) &&
    cs.all validHostChar &&
    cs.head? != some '.' &&
    cs.getLast? != some '.' &&
    !(s.splitOn ".").any (·.isEmpty)

/-- Hostname allowlist pattern for `HTTP CONNECT` egress. -/
inductive HostPattern where
  /-- Exact DNS hostname match (e.g. `github.com`). -/
  | exact (host : String)
  /-- Suffix wildcard match (`*.<suffix>`, matching `<sublabel>.<suffix>`). -/
  | wildcard (suffix : String)
  deriving Repr, DecidableEq

/-- Whether a [`HostPattern`] is well-formed. -/
def HostPattern.valid : HostPattern → Bool
  | .exact h => validHostname h
  | .wildcard s => validHostname s && s.contains '.'

/-- Whether `host` has suffix `'.' :: suffix` with a non-empty leading prefix. -/
def hasDotSuffix (host suffix : String) : Bool :=
  let h := (asciiLower host).toList
  let s := ('.' :: (asciiLower suffix).toList)
  decide (s.length < h.length) && h.drop (h.length - s.length) == s

/-- Whether `pattern` matches `host`. -/
def HostPattern.matches (pattern : HostPattern) (host : String) : Bool :=
  if !validHostname host then false
  else
    match pattern with
    | .exact h => asciiLower host == asciiLower h
    | .wildcard s => hasDotSuffix host s

/-- Whether every hostname matched by `child` is also matched by `parent`. -/
def HostPattern.within (parent child : HostPattern) : Bool :=
  match parent, child with
  | .exact p, .exact c => asciiLower p == asciiLower c
  | .wildcard p, .exact c => hasDotSuffix c p
  | .wildcard p, .wildcard c => asciiLower p == asciiLower c || hasDotSuffix c p
  | .exact _, .wildcard _ => false

/-- Whether `child` hostname allowlist is monotonically attenuated from `parent`. -/
def hostPatternsAttenuated (parent child : List HostPattern) : Bool :=
  child.all fun c => parent.any fun p => p.within c

private theorem list_drop_eq_of_suffix {α : Type} [DecidableEq α]
    {a b c : List α}
    (h1 : b.length < a.length) (heq1 : a.drop (a.length - b.length) = b)
    (h2 : c.length < b.length) (heq2 : b.drop (b.length - c.length) = c) :
    c.length < a.length ∧ a.drop (a.length - c.length) = c := by
  refine ⟨by omega, ?_⟩
  have hsum : a.length - c.length = (a.length - b.length) + (b.length - c.length) := by omega
  rw [hsum, ← List.drop_drop, heq1, heq2]

private theorem hasDotSuffix_trans {a b c : String}
    (hab : hasDotSuffix a b = true) (hbc : hasDotSuffix b c = true) :
    hasDotSuffix a c = true := by
  unfold hasDotSuffix at *
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hab hbc ⊢
  obtain ⟨hlen1, heq1⟩ := hab
  obtain ⟨hlen2, heq2⟩ := hbc
  have hcons : ('.' :: (asciiLower b).toList).drop ((asciiLower b).toList.length + 1 - ('.' :: (asciiLower c).toList).length)
      = ('.' :: (asciiLower c).toList) := by
    have hpos : (asciiLower b).toList.length + 1 - ('.' :: (asciiLower c).toList).length
        = ((asciiLower b).toList.length - ('.' :: (asciiLower c).toList).length) + 1 := by
      simp only [List.length_cons] at hlen2 ⊢
      omega
    rw [hpos, List.drop_succ_cons]
    exact heq2
  have hstep := list_drop_eq_of_suffix (a := (asciiLower a).toList)
    (b := '.' :: (asciiLower b).toList) (c := '.' :: (asciiLower c).toList)
    hlen1 heq1 (by simp only [List.length_cons] at hlen2 ⊢; omega)
    (by simpa [List.length_cons] using hcons)
  exact hstep

theorem hostPattern_within_sound {p c : HostPattern} {h : String}
    (hw : p.within c = true) (hm : c.matches h = true) :
    p.matches h = true := by
  unfold HostPattern.matches at hm ⊢
  by_cases hv : validHostname h = true
  · simp only [hv, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hm ⊢
    cases p with
    | exact ph =>
      cases c with
      | exact ch =>
        simp only [HostPattern.within, beq_iff_eq] at hw
        simp only [beq_iff_eq] at hm ⊢
        rw [hm, hw]
      | wildcard cs =>
        simp [HostPattern.within] at hw
    | wildcard ps =>
      cases c with
      | exact ch =>
        dsimp only at hm ⊢
        simp only [HostPattern.within] at hw
        simp only [beq_iff_eq] at hm
        unfold hasDotSuffix at hw ⊢
        rw [hm]
        exact hw
      | wildcard cs =>
        dsimp only at hm ⊢
        simp only [HostPattern.within, Bool.or_eq_true, beq_iff_eq] at hw
        rcases hw with heq | hsuf
        · unfold hasDotSuffix at hm ⊢
          rw [heq]
          exact hm
        · exact hasDotSuffix_trans hm hsuf
  · simp [hv] at hm

theorem hostPatternsAttenuated_empty_child (parent : List HostPattern) :
    hostPatternsAttenuated parent [] = true := by
  rfl

theorem hostPatternsAttenuated_sound {parent child : List HostPattern} {h : String}
    (hatt : hostPatternsAttenuated parent child = true)
    (hmatch : child.any (·.matches h) = true) :
    parent.any (·.matches h) = true := by
  simp only [hostPatternsAttenuated, List.all_eq_true, List.any_eq_true] at hatt hmatch ⊢
  obtain ⟨c, hcMem, hcMatch⟩ := hmatch
  obtain ⟨p, hpMem, hpWithin⟩ := hatt c hcMem
  exact ⟨p, hpMem, hostPattern_within_sound hpWithin hcMatch⟩

/-! ## IPv4, IPv4-mapped IPv6, and global unicast IPv6 filtering -/

/-- Network IP address (IPv4 as 32-bit host-order `Nat`, or IPv6 as eight 16-bit segments). -/
inductive IpAddr where
  | v4 (addr : Nat)
  | v6 (s0 s1 s2 s3 s4 s5 s6 s7 : Nat)
  deriving Repr, DecidableEq

/-- Constructs the IPv4-mapped IPv6 address `::ffff:a.b.c.d` for IPv4 `a`. -/
def mkIpv4Mapped (a : Nat) : IpAddr :=
  .v6 0 0 0 0 0 65535 (a / 65536) (a % 65536)

/-- Unwraps an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its 32-bit IPv4 `Nat`. -/
def toIpv4Mapped? : IpAddr → Option Nat
  | .v6 0 0 0 0 0 65535 hi lo =>
    if hi < 65536 && lo < 65536 then some (hi * 65536 + lo) else none
  | _ => none

/-- Whether an IPv6 address (`s0..s7`) is strictly publicly routable global
unicast (`2000::/3`, excluding loopback, unspecified, multicast, link-local
`fe80::/10`, ULA `fc00::/7`, deprecated site-local `fec0::/10`, IETF protocol
assignments / Teredo / benchmarking / ORCHID `2001::/23`, documentation
`2001:db8::/32` and `3fff::/20` (RFC 9637), 6to4 `2002::/16`, `::/96`,
`::ffff:0:0/96`, and NAT64 `64:ff9b::/96`). -/
def isGlobalUnicastV6 (s0 s1 s2 s3 s4 s5 s6 s7 : Nat) : Bool :=
  -- Must lie in global unicast 2000::/3 (`0x2000..=0x3fff`), which automatically
  -- excludes ::, ::1, ::/96, ::ffff:0:0/96, 64:ff9b::/96, fc00::/7, fe80::/10,
  -- fec0::/10, and ff00::/8. Also exclude 2001::/23 (`0x2001`, `< 0x0200`),
  -- documentation 2001:db8::/32 (`0x2001`, `0x0db8`), 6to4 2002::/16 (`0x2002`),
  -- and RFC 9637 documentation 3fff::/20 (`0x3fff`, `< 0x1000`).
  decide (8192 ≤ s0 ∧ s0 < 16384) &&
    !(s0 == 8193 && decide (s1 < 512)) &&
    !(s0 == 8193 && s1 == 3512) &&
    !(s0 == 8194) &&
    !(s0 == 16383 && decide (s1 < 4096)) &&
    decide (s1 < 65536 ∧ s2 < 65536 ∧ s3 < 65536 ∧ s4 < 65536 ∧ s5 < 65536 ∧ s6 < 65536 ∧ s7 < 65536)

/-- IPv4 ranges unconditionally forbidden by the host proxy even under explicit
`Target.cidr` allow rules: unspecified (`0.0.0.0/8`), CGNAT (`100.64.0.0/10`),
Alibaba Cloud metadata (`100.100.100.200/32`), loopback (`127.0.0.0/8`),
link-local/IMDS (`169.254.0.0/16`), GCP Private Google Access
(`199.36.153.4/30`, `199.36.153.8/30`), GCP Private Service Connect / internal
VIPs (`34.126.0.0/18`), multicast (`224.0.0.0/4`), and reserved/broadcast
(`240.0.0.0/4`). -/
def alwaysForbiddenV4 : List Cidr :=
  [⟨0, 8⟩, ⟨578682880, 18⟩, ⟨1681915904, 10⟩, ⟨1684301000, 32⟩, ⟨2130706432, 8⟩,
   ⟨2851995648, 16⟩, ⟨3341064452, 30⟩, ⟨3341064456, 30⟩, ⟨3758096384, 4⟩, ⟨4026531840, 4⟩]

/-- Whether an IPv4 address lies in an always-forbidden host-local, metadata,
multicast, or reserved range. -/
def isIpv4AlwaysForbidden (addr : Nat) : Bool :=
  alwaysForbiddenV4.any fun range => range.contains addr

/-- Whether an IPv6 address is unconditionally forbidden (either an
IPv4-mapped address whose payload is always-forbidden, or any non-global-unicast
IPv6 address). -/
def isIpv6AlwaysForbidden (s0 s1 s2 s3 s4 s5 s6 s7 : Nat) : Bool :=
  match toIpv4Mapped? (.v6 s0 s1 s2 s3 s4 s5 s6 s7) with
  | some mapped => isIpv4AlwaysForbidden mapped
  | none => !isGlobalUnicastV6 s0 s1 s2 s3 s4 s5 s6 s7

/-- Whether an IPv4 address + TCP port is permitted by `net`.
Always-forbidden ranges and `Target.sandbox` are unconditionally denied on the
shared host proxy. -/
def isIpv4Allowed (net : Spec.Network) (addr : Nat) (port : Nat) : Bool :=
  if isIpv4AlwaysForbidden addr then false
  else
    net.allow.any fun rule =>
      (match rule.proto with | none => true | some .tcp => true | some .udp => false) &&
      (match rule.port with | none => true | some p => p == port) &&
      (match rule.target with
       | .internet => Addr.internet addr
       | .cidr range => range.contains addr
       | .sandbox _ => false)

/-- Whether `(ip, port)` is permitted for TCP egress under `net`. -/
def isIpAllowed (net : Spec.Network) (ip : IpAddr) (port : Nat) (allowV6 : Bool) : Bool :=
  match ip with
  | .v4 a => isIpv4Allowed net a port
  | .v6 s0 s1 s2 s3 s4 s5 s6 s7 =>
    match toIpv4Mapped? (.v6 s0 s1 s2 s3 s4 s5 s6 s7) with
    | some mapped => isIpv4Allowed net mapped port
    | none =>
      if !allowV6 || !isGlobalUnicastV6 s0 s1 s2 s3 s4 s5 s6 s7 then false
      else
        net.allow.any fun rule =>
          (match rule.proto with | none => true | some .tcp => true | some .udp => false) &&
          (match rule.port with | none => true | some p => p == port) &&
          (match rule.target with | .internet => true | _ => false)

theorem ipv4Mapped_equiv (net : Spec.Network) {a : Nat} (ha : a < 4294967296)
    (port : Nat) (allowV6 : Bool) :
    isIpAllowed net (mkIpv4Mapped a) port allowV6 = isIpAllowed net (.v4 a) port allowV6 := by
  unfold isIpAllowed mkIpv4Mapped toIpv4Mapped?
  have hhi : a / 65536 < 65536 := by omega
  have hlo : a % 65536 < 65536 := by omega
  have hrec : a / 65536 * 65536 + a % 65536 = a := by omega
  simp [hhi, hlo, hrec]

theorem always_forbidden_v4_denied_even_with_cidr (net : Spec.Network) {a port : Nat}
    {allowV6 : Bool} (hForb : isIpv4AlwaysForbidden a = true) :
    isIpAllowed net (.v4 a) port allowV6 = false := by
  simp [isIpAllowed, isIpv4Allowed, hForb]

theorem internet_excludes_reserved_v4 {net : Spec.Network} {a port : Nat} {allowV6 : Bool}
    (hOnlyInternet : ∀ r ∈ net.allow, r.target = .internet)
    {range : Cidr} (hRes : range ∈ Addr.reserved) (hIn : range.contains a = true) :
    isIpAllowed net (.v4 a) port allowV6 = false := by
  have hNotInt : Addr.internet a = false := by
    unfold Addr.internet
    have hany : Addr.reserved.any (·.contains a) = true :=
      List.any_eq_true.mpr ⟨range, hRes, hIn⟩
    simp [hany]
  dsimp only [isIpAllowed, isIpv4Allowed]
  split
  · rfl
  · rw [List.any_eq_false]
    intro rule hmem
    have hT := hOnlyInternet rule hmem
    simp [hT, hNotInt]

theorem internet_excludes_reserved_mapped {net : Spec.Network} {a port : Nat} {allowV6 : Bool}
    (ha : a < 4294967296)
    (hOnlyInternet : ∀ r ∈ net.allow, r.target = .internet)
    {range : Cidr} (hRes : range ∈ Addr.reserved) (hIn : range.contains a = true) :
    isIpAllowed net (mkIpv4Mapped a) port allowV6 = false := by
  rw [ipv4Mapped_equiv net ha port allowV6]
  exact internet_excludes_reserved_v4 hOnlyInternet hRes hIn

theorem sandbox_target_denied_on_proxy {net : Spec.Network} {ip : IpAddr} {port : Nat}
    {allowV6 : Bool}
    (hOnlySandbox : ∀ r ∈ net.allow, ∃ id, r.target = .sandbox id) :
    isIpAllowed net ip port allowV6 = false := by
  cases ip with
  | v4 a =>
    dsimp only [isIpAllowed, isIpv4Allowed]
    split
    · rfl
    · rw [List.any_eq_false]
      intro r hmem
      obtain ⟨id, hT⟩ := hOnlySandbox r hmem
      simp [hT]
  | v6 s0 s1 s2 s3 s4 s5 s6 s7 =>
    dsimp only [isIpAllowed]
    cases toIpv4Mapped? (.v6 s0 s1 s2 s3 s4 s5 s6 s7) with
    | some mapped =>
      dsimp only [isIpv4Allowed]
      split
      · rfl
      · rw [List.any_eq_false]
        intro r hmem
        obtain ⟨id, hT⟩ := hOnlySandbox r hmem
        simp [hT]
    | none =>
      dsimp only
      by_cases hcond : (!allowV6 || !isGlobalUnicastV6 s0 s1 s2 s3 s4 s5 s6 s7) = true
      · simp [hcond]
      · simp only [hcond, Bool.false_eq_true, ↓reduceIte]
        rw [List.any_eq_false]
        intro r hmem
        obtain ⟨id, hT⟩ := hOnlySandbox r hmem
        simp [hT]

theorem ipv6_disabled_denies_native_v6 {net : Spec.Network}
    {s0 s1 s2 s3 s4 s5 s6 s7 port : Nat}
    (hNotMapped : toIpv4Mapped? (.v6 s0 s1 s2 s3 s4 s5 s6 s7) = none) :
    isIpAllowed net (.v6 s0 s1 s2 s3 s4 s5 s6 s7) port false = false := by
  simp [isIpAllowed, hNotMapped]

/-! ## Monotonic proxy network attenuation & taint rules -/

/-- Strictly offline network (zero DNS, zero allow rules, zero published ports). -/
def offlineNet : Spec.Network := ⟨false, [], [], [], false⟩

/-- Computes the monotonically attenuated [`Spec.Network`] granted to a proxy
request or FOD worker under `parentNet` and disclosure `domain`. -/
def attenuateProxyNetwork (parentNet : Spec.Network) (allowNet isEligible : Bool)
    (domain : String) : Spec.Network :=
  if !isEligible || !allowNet || (!parentNet.dns && parentNet.allow.isEmpty && parentNet.publish.isEmpty) then
    offlineNet
  else
    let isPublic := domain == "public"
    let filtered := parentNet.allow.filter fun rule =>
      match rule.target with
      | .internet => isPublic
      | .cidr _ => true
      | .sandbox _ => false
    if filtered.isEmpty then offlineNet
    else ⟨parentNet.dns, filtered, [], parentNet.hostAllowlist, parentNet.proxyOnly⟩

theorem non_eligible_always_offline (parentNet : Spec.Network) (allowNet : Bool) (dom : String) :
    attenuateProxyNetwork parentNet allowNet false dom = offlineNet := by
  simp [attenuateProxyNetwork]

theorem disallowed_or_offline_parent_offline (parentNet : Spec.Network) (isEligible : Bool)
    (dom : String) :
    attenuateProxyNetwork parentNet false isEligible dom = offlineNet := by
  simp [attenuateProxyNetwork]

theorem proxy_strips_publish_and_peers (parentNet : Spec.Network)
    (allowNet isEligible : Bool) (dom : String) :
    (attenuateProxyNetwork parentNet allowNet isEligible dom).publish = [] ∧
      ∀ r ∈ (attenuateProxyNetwork parentNet allowNet isEligible dom).allow,
        ∀ id, r.target ≠ .sandbox id := by
  unfold attenuateProxyNetwork
  split
  · simp [offlineNet]
  · dsimp only
    split
    · simp [offlineNet]
    · refine ⟨rfl, ?_⟩
      intro r hr id hEq
      simp only [List.mem_filter] at hr
      rw [hEq] at hr
      simp at hr

theorem tainted_strips_internet (parentNet : Spec.Network)
    (allowNet isEligible : Bool) {dom : String} (hne : dom ≠ "public") :
    ∀ r ∈ (attenuateProxyNetwork parentNet allowNet isEligible dom).allow,
      r.target ≠ .internet := by
  have hpub : (dom == "public") = false := by simp [hne]
  unfold attenuateProxyNetwork
  split
  · simp [offlineNet]
  · dsimp only
    rw [hpub]
    split
    · simp [offlineNet]
    · intro r hr hEq
      simp only [List.mem_filter] at hr
      rw [hEq] at hr
      simp at hr

private theorem withinAllow_refl {r : Spec.Allow}
    (hValid : ∀ range, r.target = .cidr range → range.valid = true) :
    Nesting.withinAllow r r = true := by
  unfold Nesting.withinAllow Nesting.withinTarget Nesting.withinPort Nesting.withinProto
  have hp : (match r.port, r.port with | none, _ => true | some p, some c => p == c | some _, none => false) = true := by
    cases r.port <;> simp
  have hpr : (match r.proto, r.proto with | none, _ => true | some p, some c => p == c | some _, none => false) = true := by
    cases r.proto <;> simp
  have ht : (match r.target, r.target with
    | .internet, .internet => true
    | .internet, .cidr cRange =>
      cRange.valid && !Addr.reserved.any fun res => cRange.within res || res.within cRange
    | .cidr pRange, .cidr cRange => pRange.valid && cRange.valid && cRange.within pRange
    | .sandbox pId, .sandbox cId => pId == cId
    | _, _ => false) = true := by
    cases h : r.target with
    | internet => rfl
    | sandbox id => simp
    | cidr range =>
      have hv := hValid range h
      have hbits : range.bits ≤ 32 := by
        unfold Cidr.valid at hv
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
        exact hv.1.1
      have hw : range.within range = true := by
        simp [Cidr.within, Cidr.contains, hbits]
      simp [hv, hw]
  simp only [Bool.and_eq_true]
  exact ⟨⟨ht, hp⟩, hpr⟩

theorem attenuateProxyNetwork_refines_parent (parentNet : Spec.Network)
    (allowNet isEligible : Bool) (dom : String)
    (hCidrsValid : ∀ r ∈ parentNet.allow, ∀ range, r.target = .cidr range → range.valid = true) :
    Nesting.networkAttenuated parentNet
      (attenuateProxyNetwork parentNet allowNet isEligible dom) = true := by
  unfold attenuateProxyNetwork
  split
  · simp [offlineNet, Nesting.networkAttenuated, Nesting.hostAllowlistAttenuated]
  · dsimp only
    split
    · simp [offlineNet, Nesting.networkAttenuated, Nesting.hostAllowlistAttenuated]
    · simp only [Nesting.networkAttenuated, Bool.and_eq_true, List.isEmpty_nil,
        List.all_eq_true, List.any_eq_true]
      refine ⟨⟨⟨⟨by cases parentNet.dns <;> rfl, trivial⟩, ?_⟩, ?_⟩, by cases parentNet.proxyOnly <;> simp⟩
      · intro cRule hcMem
        simp only [List.mem_filter] at hcMem
        exact ⟨cRule, hcMem.1, withinAllow_refl (hCidrsValid cRule hcMem.1)⟩
      · cases hhl : parentNet.hostAllowlist with
        | nil => simp [Nesting.hostAllowlistAttenuated]
        | cons x xs =>
          simp only [Nesting.hostAllowlistAttenuated, List.isEmpty_cons, Bool.false_or,
            Bool.not_false, Bool.true_and, List.all_eq_true, List.any_eq_true, Bool.or_eq_true]
          right
          intro c hc
          exact ⟨c, hc, Nesting.hostPatternCovers_refl c⟩

/-! ## Disclosure lattice join -/

/-- Lattice join on parsed disclosure domains (`public ≤ private/a`, disjoint
`private/a` and `private/b` have no join). -/
def domainJoin (a b : Nesting.Domain) : Option Nesting.Domain :=
  match a, b with
  | .publicDomain, other => some other
  | other, .publicDomain => some other
  | .privateDomain x, .privateDomain y =>
    if x == y then some (.privateDomain x) else none

theorem domainJoin_disjoint_private_none {a b : String} (hne : a ≠ b) :
    domainJoin (.privateDomain a) (.privateDomain b) = none := by
  simp [domainJoin, hne]

/-! ## General `HTTP CONNECT` + TLS SNI verification -/

/-- Per-sandbox policy governing `HTTP CONNECT` tunnels on `aos-net-proxy`. -/
structure ConnectPolicy where
  /-- Whether `CONNECT` is enabled for this sandbox. -/
  connectAllowed : Bool
  /-- Whether observed TLS `ClientHello` SNI must match the `CONNECT` host. -/
  requireSniMatch : Bool
  /-- Optional hostname allowlist (when non-empty, host must match at least one pattern). -/
  hosts : List HostPattern
  /-- Effective attenuated network policy. -/
  network : Spec.Network
  /-- Sandbox disclosure domain. -/
  domain : String
  /-- Whether tainted domains may use explicit non-`Internet` CIDR rules for `CONNECT`. -/
  allowTaintedExplicitCidr : Bool
  deriving Repr, DecidableEq

/-- Decides whether a `CONNECT host:port` request (with optional observed TLS
`ClientHello` SNI) is permitted by `pol` prior to/during TLS handshake. -/
def authorizeConnect (pol : ConnectPolicy) (host : String) (port : Nat)
    (isIpLiteral : Bool) (observedSni : Option String) : Bool :=
  let hasCidr := pol.network.allow.any fun r => match r.target with | .cidr _ => true | _ => false
  pol.connectAllowed &&
    !pol.network.allow.isEmpty &&
    decide (1 ≤ port ∧ port ≤ 65535) &&
    (isIpLiteral || (validHostname host && pol.network.dns)) &&
    (pol.domain == "public" || (pol.allowTaintedExplicitCidr && hasCidr)) &&
    (pol.hosts.isEmpty || pol.hosts.any (·.matches host)) &&
    (!pol.requireSniMatch ||
      match observedSni with
      | none => false
      | some sni => asciiLower sni == asciiLower host)

theorem connect_denied_when_disabled (pol : ConnectPolicy) (host : String) (port : Nat)
    (isIp : Bool) (sni : Option String) (h : pol.connectAllowed = false) :
    authorizeConnect pol host port isIp sni = false := by
  simp [authorizeConnect, h]

theorem connect_denied_when_offline (pol : ConnectPolicy) (host : String) (port : Nat)
    (isIp : Bool) (sni : Option String) (h : pol.network.allow = []) :
    authorizeConnect pol host port isIp sni = false := by
  simp [authorizeConnect, h]

theorem connect_requires_sni_match (pol : ConnectPolicy) (host : String) (port : Nat)
    (isIp : Bool) (sni : Option String)
    (hReq : pol.requireSniMatch = true)
    (hOk : authorizeConnect pol host port isIp sni = true) :
    ∃ s, sni = some s ∧ asciiLower s = asciiLower host := by
  unfold authorizeConnect at hOk
  simp only [hReq, Bool.not_true, Bool.false_or, Bool.and_eq_true] at hOk
  cases sni with
  | none => simp at hOk
  | some s =>
    simp only [beq_iff_eq] at hOk
    exact ⟨s, rfl, hOk.2⟩

theorem connect_tainted_denied_without_explicit_cidr (pol : ConnectPolicy)
    (host : String) (port : Nat) (isIp : Bool) (sni : Option String)
    (hTainted : pol.domain ≠ "public") (hNoCidr : pol.allowTaintedExplicitCidr = false) :
    authorizeConnect pol host port isIp sni = false := by
  have hpub : (pol.domain == "public") = false := by simp [hTainted]
  simp [authorizeConnect, hpub, hNoCidr]

/-! ## Content-addressed fetch policy, redirects, and CAS/singleflight isolation -/

/-- Supported HTTP schemes for content-addressed fetches. -/
inductive Scheme where
  | https
  | http
  deriving Repr, DecidableEq

/-- Host-level egress mode for content-addressed fetches on `aos-net-proxy`. -/
inductive FetchEgressMode where
  | cacheOnly
  | mirrorByHash
  | attenuatedNetwork (allowTaintedExplicitCidr : Bool)
  deriving Repr, DecidableEq

/-- Whether a redirect transition `fromScheme -> toScheme` is allowed.
Downgrading `https -> http` is unconditionally forbidden even when `allowHttp = true`. -/
def redirectSchemeAllowed (fromScheme toScheme : Scheme) (allowHttp : Bool) : Bool :=
  match fromScheme, toScheme with
  | .https, .https => true
  | .https, .http => false
  | .http, .https => true
  | .http, .http => allowHttp

theorem no_https_to_http_downgrade (allowHttp : Bool) :
    redirectSchemeAllowed .https .http allowHttp = false := by
  rfl

/-- Authorizes a guest-supplied URL hop for content-addressed fetching. -/
def authorizeArbitraryUrl (mode : FetchEgressMode) (allowFetchNet : Bool)
    (net : Spec.Network) (domain : String) (isIpLiteral : Bool) : Bool :=
  match mode with
  | .cacheOnly => false
  | .mirrorByHash => false
  | .attenuatedNetwork allowTaintedCidr =>
    allowFetchNet &&
      !net.allow.isEmpty &&
      (isIpLiteral || net.dns) &&
      (domain == "public" || allowTaintedCidr)

theorem dns_disabled_denies_hostname (mode : FetchEgressMode) (allowFetchNet : Bool)
    (net : Spec.Network) (domain : String) (hNoDns : net.dns = false) :
    authorizeArbitraryUrl mode allowFetchNet net domain false = false := by
  cases mode <;> simp [authorizeArbitraryUrl, hNoDns]

theorem tainted_arbitrary_url_denied (allowFetchNet : Bool) (net : Spec.Network)
    {domain : String} (hTainted : domain ≠ "public") (isIp : Bool) :
    authorizeArbitraryUrl (.attenuatedNetwork false) allowFetchNet net domain isIp = false := by
  have hpub : (domain == "public") = false := by simp [hTainted]
  simp [authorizeArbitraryUrl, hpub]

/-- Authorizes a resolved `(ip, port)` for a non-mirror fetch under `domain`.
For tainted domains, unconstrained `Target.internet` is stripped so only
explicit `Target.cidr` rules can authorize the address. -/
def authorizeResolvedAddr (net : Spec.Network) (domain : String)
    (ip : IpAddr) (port : Nat) (allowV6 : Bool) : Bool :=
  let effNet : Spec.Network :=
    if domain == "public" then net
    else ⟨net.dns, net.allow.filter fun r => match r.target with | .cidr _ => true | _ => false, [], net.hostAllowlist, net.proxyOnly⟩
  isIpAllowed effNet ip port allowV6

/-- Route component used in singleflight deduplication keys.
In `cacheOnly` and `mirrorByHash` modes the guest URL is ignored completely. -/
def singleflightRoute (mode : FetchEgressMode) (guestUrl : String) : String :=
  match mode with
  | .cacheOnly => ""
  | .mirrorByHash => ""
  | .attenuatedNetwork _ => guestUrl

theorem mirrorByHash_url_independent (u1 u2 : String) :
    singleflightRoute .mirrorByHash u1 = singleflightRoute .mirrorByHash u2 := by
  rfl

theorem cacheOnly_url_independent (u1 u2 : String) :
    singleflightRoute .cacheOnly u1 = singleflightRoute .cacheOnly u2 := by
  rfl

/-- Domain- and policy-partitioned singleflight key. -/
structure SingleflightKey where
  domain : String
  policyFp : Nat
  route : String
  digest : String
  deriving Repr, DecidableEq

theorem singleflight_domain_and_policy_isolated {k1 k2 : SingleflightKey}
    (h : k1.domain ≠ k2.domain ∨ k1.policyFp ≠ k2.policyFp) :
    k1 ≠ k2 := by
  intro heq
  subst heq
  rcases h with hd | hp
  · exact hd rfl
  · exact hp rfl

/-- Abstract domain-partitioned content-addressed store. -/
abbrev CasState := String → String → Option String

/-- Reads a verified blob strictly within `domain`. -/
def casLookup (st : CasState) (domain digest : String) : Option String :=
  st domain digest

/-- Commits `blob` into `domain` only when `actualDigest == expectedDigest`. -/
def casCommit (st : CasState) (domain expectedDigest actualDigest blob : String) : CasState :=
  if actualDigest == expectedDigest then
    fun d h => if d == domain && h == expectedDigest then some blob else st d h
  else st

theorem cas_domain_non_interference (st : CasState) {d1 d2 : String} (hne : d1 ≠ d2)
    (exp actual blob h : String) :
    casLookup (casCommit st d1 exp actual blob) d2 h = casLookup st d2 h := by
  have hneq : (d2 == d1) = false := by simp [Ne.symm hne]
  unfold casLookup casCommit
  split
  · simp [hneq]
  · rfl

theorem cas_commit_requires_digest_match (st : CasState) (d exp actual blob : String)
    (hne : actual ≠ exp) :
    casCommit st d exp actual blob = st := by
  have hneq : (actual == exp) = false := by simp [hne]
  simp [casCommit, hneq]

end Sandbox.NetProxy
