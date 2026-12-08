import Hub.Delivery.Endpoint
import Hub.Delivery.Ipv6Text

/-!
# Endpoint origins: one spelling, one identity

`Hub.Delivery.Endpoint` defines the endpoint origin, its validator, its
canonical text, and the bytes its identity digest is computed over. This
module proves the two facts that make those definitions an identity: the
canonical text of an origin parses back to that origin, and the identity
input determines the origin and the network boundary fingerprint.

## Design

* **Idempotent canonicalization.** For every valid origin,
  `parse (render origin) = origin` (`render_parse`), whether the host is a
  DNS name, an IPv4 address, or an IPv6 address. Re-validating a stored
  origin, or parsing the request authority a client derived from the
  canonical text, yields the same typed value, and two origins with the
  same text are the same origin (`render_injective`). The IPv6 part of the
  argument, that the compressed bracketed form reads back as the same eight
  groups, is `Hub.Delivery.Ipv6Text`.
* **One way to take the host out of an authority.** A canonical DNS or IPv4
  host contains no colon and does not begin with `[`, so it is the text up
  to the first colon; a canonical IPv6 host is bracketed and its text
  contains no `]` or `%`, so it is the text between the brackets
  (`splitHostPort_render`). No canonical host of any kind contains `@`,
  `/`, `?`, or `#` (`renderHost_marks`).
* **Unambiguous identity input.** Every field of `identityInput` has a
  fixed width or is preceded by its length, so the bytes can be read back
  in exactly one way (`identityInput_injective`). This holds for all three
  host kinds.

## Theorems

* `render_parse`: the canonical text of every valid origin parses back to
  the origin.
* `render_injective`: valid origins with the same canonical text are equal.
* `identityInput_injective`: valid origins with the same identity input are
  equal, and so are the fingerprints.

Supporting lemmas:

* `decimal_digits`, `parseNumber_decimal`: the decimal spelling of a number
  below 100000 is digits that parse back to it.
* `lower_fixed`: lower-casing a DNS character changes nothing.
* `parseScheme_text`, `parseHost_dns`, `parseHost_ipv4`, `parseHost_render`,
  `renderHost_clean`: the steps of `render_parse` for DNS and IPv4 hosts.
* `splitHostPort_plain`, `renderHost_marks`, `splitHostPort_render`: how the
  host of any kind is delimited inside an authority.
* `u32_injective`, `u16_injective`, `groupBytes_injective`: the fixed-width
  encodings are injective on their ranges.
* `hostBytes_bound`, `hostBytes_injective`: a valid host's identity bytes
  are short and determine the host within its kind.
-/

namespace Hub.Delivery.Endpoint

open Hub.Retention (Text splitOn splitFirst join splitOn_join splitFirst_append splitFirst_clean
  mem_join)

/-! ## Decimal round trip -/

/-- The decimal spelling of a number below 100000 consists of digits. -/
theorem decimal_digits {n : Nat} (bound : n < 100000) : ∀ c ∈ decimal n, isDigit c = true := by
  intro c member
  simp only [decimal] at member
  simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq]
  split at member
  · simp only [List.mem_singleton] at member; omega
  · split at member
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member; omega
    · split at member
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at member; omega
      · split at member
        · simp only [List.mem_cons, List.not_mem_nil, or_false] at member; omega
        · simp only [List.mem_cons, List.not_mem_nil, or_false] at member; omega

/-- The decimal spelling of a number below 100000 parses back to it. -/
theorem parseNumber_decimal {n : Nat} (bound : n < 100000) : parseNumber (decimal n) = some n := by
  have digits := decimal_digits bound
  by_cases one : n < 10
  · have isOne : decimal n = [48 + n] := by simp [decimal, one]
    rw [isOne] at digits ⊢
    simp [parseNumber, digits (48 + n) (by simp)]
  · have shape : ∃ d e rest, decimal n = d :: e :: rest ∧ d ≠ 48 ∧
        numberValue (d :: e :: rest) = n := by
      simp only [decimal, one, ↓reduceIte]
      split
      · exact ⟨_, _, _, rfl, by omega, by simp only [numberValue, List.foldl]; omega⟩
      · split
        · exact ⟨_, _, _, rfl, by omega, by simp only [numberValue, List.foldl]; omega⟩
        · split
          · exact ⟨_, _, _, rfl, by omega, by simp only [numberValue, List.foldl]; omega⟩
          · exact ⟨_, _, _, rfl, by omega, by simp only [numberValue, List.foldl]; omega⟩
    obtain ⟨d, e, rest, isLong, lead, value⟩ := shape
    rw [isLong] at digits ⊢
    have all : (d :: e :: rest).all isDigit = true := List.all_eq_true.mpr digits
    simp only [parseNumber, ne_eq, lead, not_false_eq_true, all, and_self, ↓reduceIte, value]

/-! ## Canonical text round trip -/

/-- Lower-casing a canonical DNS character changes nothing. -/
theorem lower_fixed {value : Text} (clean : value.all isDnsChar = true) :
    value.map lower = value := by
  induction value with
  | nil => rfl
  | cons c rest ih =>
    simp only [List.all_cons, Bool.and_eq_true] at clean
    have same : lower c = c := by
      have kind := clean.1
      simp only [isDnsChar, isLdh, isDigit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
        beq_iff_eq] at kind
      simp only [lower]
      split <;> omega
    simp [same, ih clean.2]

/-- A scheme's own spelling names it. -/
theorem parseScheme_text (scheme : Scheme) : parseScheme scheme.text = some scheme := by
  cases scheme <;> decide

/-- A canonical DNS name parses as itself. -/
theorem parseHost_dns {name : Text} (valid : dnsValid name = true) :
    parseHost false name = .ok (.dns name) := by
  have parts := valid
  simp only [dnsValid, Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq,
    decide_eq_true_eq] at parts
  obtain ⟨⟨⟨⟨⟨⟨nonEmpty, _⟩, chars⟩, notNumeric⟩, noDot⟩, _⟩, _⟩ := parts
  have same := lower_fixed chars
  simp only [parseHost, Bool.false_eq_true, ↓reduceIte, nonEmpty, same, notNumeric, noDot, valid]

/-- Four octets below 256 parse from their dotted decimal spelling. -/
theorem parseHost_ipv4 {octets : List Nat} (valid : (Host.ipv4 octets).valid = true) :
    parseHost false (renderHost (.ipv4 octets)) = .ok (.ipv4 octets) := by
  have parts := valid
  simp only [Host.valid, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq] at parts
  obtain ⟨count, small⟩ := parts
  match octets, count with
  | [a, b, c, d], _ =>
    have ha := small a (by simp)
    have hb := small b (by simp)
    have hc := small c (by simp)
    have hd := small d (by simp)
    have digits : ∀ n, n < 256 → ∀ ch ∈ decimal n, isDigit ch = true :=
      fun n bound => decimal_digits (by omega)
    have noDot : ∀ n, n < 256 → (46 : Nat) ∉ decimal n := by
      intro n bound member
      have kind := digits n bound 46 member
      simp [isDigit] at kind
    have octet : ∀ n, n < 256 → parseOctet (decimal n) = some n := by
      intro n bound
      simp [parseOctet, parseNumber_decimal (show n < 100000 by omega), bound]
    have nonEmpty : ∀ n, decimal n ≠ [] := by
      intro n
      simp only [decimal]
      split
      · simp
      · split
        · simp
        · split
          · simp
          · split <;> simp
    let rendered := join [46] [decimal a, decimal b, decimal c, decimal d]
    have pieces : splitOn 46 rendered = [decimal a, decimal b, decimal c, decimal d] :=
      splitOn_join 46 (by simp) (by
        intro piece member
        simp only [List.mem_cons, List.not_mem_nil, or_false] at member
        rcases member with rfl | rfl | rfl | rfl
        · exact noDot a ha
        · exact noDot b hb
        · exact noDot c hc
        · exact noDot d hd)
    have chars : rendered.all isDigitOrDot = true := by
      apply List.all_eq_true.mpr
      intro ch member
      simp only [isDigitOrDot, Bool.or_eq_true, beq_iff_eq]
      rcases mem_join member with inSep | ⟨piece, listed, inside⟩
      · exact .inr (by simpa using inSep)
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at listed
        rcases listed with rfl | rfl | rfl | rfl
        · exact .inl (digits a ha ch inside)
        · exact .inl (digits b hb ch inside)
        · exact .inl (digits c hc ch inside)
        · exact .inl (digits d hd ch inside)
    have dnsChars : rendered.all isDnsChar = true := by
      apply List.all_eq_true.mpr
      intro ch member
      have kind := List.all_eq_true.mp chars ch member
      simp only [isDigitOrDot, Bool.or_eq_true, beq_iff_eq] at kind
      simp only [isDnsChar, isLdh, Bool.or_eq_true, beq_iff_eq]
      rcases kind with digit | dot
      · exact .inl (.inl (.inr digit))
      · exact .inr dot
    have same := lower_fixed dnsChars
    have notEmpty : rendered.isEmpty = false := by
      have := Hub.Retention.join_ne_nil [46] [decimal b, decimal c, decimal d] (nonEmpty a)
      simpa [rendered] using this
    have parsed : parseV4 rendered = some [a, b, c, d] := by
      simp [parseV4, pieces, parseAll, octet a ha, octet b hb, octet c hc, octet d hd]
    show parseHost false rendered = _
    simp only [parseHost, Bool.false_eq_true, ↓reduceIte, notEmpty, same, chars, parsed, valid]

/-- The canonical authority of a valid origin with a DNS or IPv4 host
contains no `@`, `/`, `?`, `#`, or `[`, and its host part contains no `:`.
-/
theorem renderHost_clean {host : Host} (valid : host.valid = true)
    (textual : ∀ groups, host ≠ .ipv6 groups) :
    ∀ c ∈ renderHost host, isDnsChar c = true := by
  cases host with
  | dns name =>
    simp only [Host.valid, dnsValid, Bool.and_eq_true] at valid
    exact List.all_eq_true.mp valid.1.1.1.1.2
  | ipv4 octets =>
    simp only [Host.valid, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at valid
    intro c member
    simp only [isDnsChar, isLdh, Bool.or_eq_true, beq_iff_eq]
    rcases mem_join member with inSep | ⟨piece, listed, inside⟩
    · exact .inr (by simpa using inSep)
    · obtain ⟨octet, isOctet, spelled⟩ := List.mem_map.mp listed
      rw [← spelled] at inside
      exact .inl (.inl (.inr (decimal_digits (by have := valid.2 octet isOctet; omega) c inside)))
  | ipv6 groups => exact absurd rfl (textual groups)

/-- The host of a valid origin with a DNS or IPv4 host parses from its
rendering. -/
theorem parseHost_render {host : Host} (valid : host.valid = true)
    (textual : ∀ groups, host ≠ .ipv6 groups) :
    parseHost false (renderHost host) = .ok host := by
  cases host with
  | dns name => exact parseHost_dns valid
  | ipv4 octets => exact parseHost_ipv4 valid
  | ipv6 groups => exact absurd rfl (textual groups)

/-- An authority that does not begin with `[` is split at its first colon.
-/
theorem splitHostPort_plain {authority : Text} (unbracketed : ∀ rest, authority ≠ 91 :: rest) :
    splitHostPort authority =
      .ok (false, (splitFirst 58 authority).1, (splitFirst 58 authority).2) := by
  cases shape : authority with
  | nil => rfl
  | cons c rest =>
    have differs : c ≠ 91 := fun same => unbracketed rest (by rw [shape, same])
    simp only [splitHostPort]
    split
    · rename_i heq
      simp only [List.cons.injEq] at heq
      exact absurd heq.1 differs
    · rfl

/-- The canonical host text of a valid host of any kind contains no `@`,
`/`, `?`, or `#`, so the parser never mistakes part of it for credentials, a
path, a query, or a fragment. -/
theorem renderHost_marks {host : Host} (valid : host.valid = true) {mark : Nat}
    (which : mark = 64 ∨ mark = 47 ∨ mark = 63 ∨ mark = 35) : mark ∉ renderHost host := by
  intro member
  have textualCase : (∀ groups, host ≠ .ipv6 groups) → False := by
    intro textual
    have kind := renderHost_clean valid textual mark member
    simp only [isDnsChar, isLdh, isDigit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
      beq_iff_eq] at kind
    omega
  cases host with
  | dns name => exact textualCase (fun _ same => Host.noConfusion same)
  | ipv4 octets => exact textualCase (fun _ same => Host.noConfusion same)
  | ipv6 groups =>
    simp only [Host.valid, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at valid
    simp only [renderHost, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at member
    rcases member with (opening | inside) | closing
    · omega
    · rcases renderV6_chars valid.1.2 mark inside with hex | colon
      · have marks := hex_not_mark hex
        omega
      · omega
    · omega

/-- How the canonical host text of a valid host is read back out of an
authority, alone or followed by a port: a DNS name or an IPv4 address is the
text up to the first colon, an IPv6 address is the text between the
brackets, and in each case that text parses as the host. -/
theorem splitHostPort_render {host : Host} (valid : host.valid = true) :
    ∃ bracketed inner, parseHost bracketed inner = .ok host
      ∧ splitHostPort (renderHost host) = .ok (bracketed, inner, none)
      ∧ ∀ digits, splitHostPort (renderHost host ++ 58 :: digits)
          = .ok (bracketed, inner, some digits) := by
  have textualCase : (∀ groups, host ≠ .ipv6 groups) →
      parseHost false (renderHost host) = .ok host
        ∧ splitHostPort (renderHost host) = .ok (false, renderHost host, none)
        ∧ ∀ digits, splitHostPort (renderHost host ++ 58 :: digits)
            = .ok (false, renderHost host, some digits) := by
    intro textual
    have hostNot : ∀ mark : Nat, mark = 58 ∨ mark = 91 → mark ∉ renderHost host := by
      intro mark which member
      have kind := renderHost_clean valid textual mark member
      simp only [isDnsChar, isLdh, isDigit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
        beq_iff_eq] at kind
      omega
    refine ⟨parseHost_render valid textual, ?_, ?_⟩
    · rw [splitHostPort_plain (fun rest shape => hostNot 91 (by omega) (by rw [shape]; simp)),
        splitFirst_clean 58 (hostNot 58 (by omega))]
    · intro digits
      have unbracketed : ∀ rest, renderHost host ++ 58 :: digits ≠ 91 :: rest := by
        intro rest shape
        cases text : renderHost host with
        | nil => rw [text] at shape; simp at shape
        | cons c more =>
          rw [text] at shape
          simp only [List.cons_append, List.cons.injEq] at shape
          exact hostNot 91 (by omega) (by rw [text, shape.1]; simp)
      rw [splitHostPort_plain unbracketed, splitFirst_append 58 digits (hostNot 58 (by omega))]
  cases host with
  | dns name => exact ⟨false, _, textualCase (fun _ same => Host.noConfusion same)⟩
  | ipv4 octets => exact ⟨false, _, textualCase (fun _ same => Host.noConfusion same)⟩
  | ipv6 groups =>
    have small := valid
    simp only [Host.valid, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at small
    have innerNot : ∀ mark : Nat, mark = 93 ∨ mark = 37 → mark ∉ renderV6 groups := by
      intro mark which member
      rcases renderV6_chars small.1.2 mark member with hex | colon
      · have marks := hex_not_mark hex
        omega
      · omega
    have noZone : (renderV6 groups).contains 37 = false := by
      simpa using innerNot 37 (by omega)
    refine ⟨true, renderV6 groups, parseHost_ipv6 valid, ?_, ?_⟩
    · have shape : renderHost (.ipv6 groups) = 91 :: (renderV6 groups ++ [93]) := rfl
      simp only [shape, splitHostPort,
        splitFirst_append 93 [] (innerNot 93 (by omega)), noZone, Bool.false_eq_true, ↓reduceIte]
    · intro digits
      have shape : renderHost (.ipv6 groups) ++ 58 :: digits
          = 91 :: (renderV6 groups ++ 93 :: 58 :: digits) := by
        simp [renderHost]
      simp only [shape, splitHostPort,
        splitFirst_append 93 (58 :: digits) (innerNot 93 (by omega)), noZone, Bool.false_eq_true,
        ↓reduceIte]

/-- The canonical text of a valid origin parses back to the origin, for
every kind of host: a DNS name, an IPv4 address, or an IPv6 address in its
bracketed canonical form. Parsing the canonical text of an accepted origin
therefore changes nothing: canonicalization is idempotent. -/
theorem render_parse {origin : Origin} (valid : origin.valid = true) :
    parse (render origin) = .ok origin := by
  obtain ⟨scheme, host, port⟩ := origin
  simp only [Origin.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
  obtain ⟨⟨low, high⟩, hostValid⟩ := valid
  obtain ⟨bracketed, inner, hostParsed, bare, withPort⟩ := splitHostPort_render hostValid
  have portDigits := decimal_digits (show port < 100000 by omega)

  -- Neither the host nor the port contains a character that would make the
  -- parser see credentials, a path, a query, or a fragment.
  have portNot : ∀ mark : Nat, mark = 64 ∨ mark = 47 ∨ mark = 63 ∨ mark = 35 →
      mark ∉ decimal port := by
    intro mark which member
    have kind := portDigits mark member
    simp only [isDigit, Bool.and_eq_true, decide_eq_true_eq] at kind
    omega
  have schemeClean : (58 : Nat) ∉ scheme.text := by cases scheme <;> decide
  have authorityNot : ∀ mark : Nat, mark = 64 ∨ mark = 47 ∨ mark = 63 ∨ mark = 35 →
      mark ∉ renderAuthority ⟨scheme, host, port⟩ := by
    intro mark which member
    simp only [renderAuthority, renderPort, List.mem_append] at member
    rcases member with inHost | inPort
    · exact renderHost_marks hostValid which inHost
    · split at inPort
      · simp at inPort
      · rcases List.mem_cons.mp inPort with colon | digit
        · omega
        · exact portNot mark which digit
  have noAt : (renderAuthority ⟨scheme, host, port⟩).contains 64 = false := by
    simpa using authorityNot 64 (by omega)
  have noSlash : (renderAuthority ⟨scheme, host, port⟩).contains 47 = false := by
    simpa using authorityNot 47 (by omega)
  have noQuery : (renderAuthority ⟨scheme, host, port⟩).contains 63 = false := by
    simpa using authorityNot 63 (by omega)
  have noHash : (renderAuthority ⟨scheme, host, port⟩).contains 35 = false := by
    simpa using authorityNot 35 (by omega)

  -- The authority splits into the host and the port.
  have halves : splitHostPort (renderAuthority ⟨scheme, host, port⟩) =
      .ok (bracketed, inner,
        if port = scheme.defaultPort then none else some (decimal port)) := by
    simp only [renderAuthority, renderPort]
    split
    · simp only [List.append_nil, bare]
    · exact withPort (decimal port)
  have authority : parseAuthority scheme (renderAuthority ⟨scheme, host, port⟩) =
      .ok ⟨scheme, host, port⟩ := by
    by_cases isDefault : port = scheme.defaultPort
    · have portText : (if port = scheme.defaultPort then none else some (decimal port))
          = (none : Option Text) := by simp [isDefault]
      rw [portText] at halves
      simp only [parseAuthority, noAt, noSlash, noQuery, noHash, Bool.false_eq_true, ↓reduceIte,
        Bool.or_self, halves, hostParsed]
      rw [isDefault]
    · have portText : (if port = scheme.defaultPort then none else some (decimal port))
          = some (decimal port) := by simp [isDefault]
      rw [portText] at halves
      simp only [parseAuthority, noAt, noSlash, noQuery, noHash, Bool.false_eq_true, ↓reduceIte,
        Bool.or_self, halves, hostParsed, parsePort,
        parseNumber_decimal (show port < 100000 by omega), low, high, and_self]

  show parse (scheme.text ++ 58 :: 47 :: 47 :: renderAuthority ⟨scheme, host, port⟩) = _
  simp only [parse, splitFirst_append 58 _ schemeClean, parseScheme_text,
    splitFirst_clean 47 (authorityNot 47 (by omega)), authority]

/-- Valid origins with the same canonical text are equal, whatever kind of
host they have: an origin has one canonical spelling and a spelling names
one origin. -/
theorem render_injective {a b : Origin} (validA : a.valid = true) (validB : b.valid = true)
    (same : render a = render b) : a = b := by
  have first := render_parse validA
  have second := render_parse validB
  rw [same, second] at first
  exact (Except.ok.inj first).symm

/-! ## The identity input is unambiguous -/

/-- Lengths below 2^32 with the same four bytes are equal. -/
theorem u32_injective {a b : Nat} (boundA : a < 4294967296) (boundB : b < 4294967296)
    (same : u32 a = u32 b) : a = b := by
  simp only [u32, List.cons.injEq, and_true] at same
  omega

/-- Ports below 65536 with the same two bytes are equal. -/
theorem u16_injective {a b : Nat} (boundA : a < 65536) (boundB : b < 65536)
    (same : u16 a = u16 b) : a = b := by
  simp only [u16, List.cons.injEq, and_true] at same
  omega

/-- Groups below 65536 with the same bytes are equal. -/
theorem groupBytes_injective : ∀ {a b : List Nat}, (∀ g ∈ a, g < 65536) → (∀ g ∈ b, g < 65536) →
    groupBytes a = groupBytes b → a = b
  | [], [], _, _, _ => rfl
  | [], _ :: _, _, _, same => by simp [groupBytes] at same
  | _ :: _, [], _, _, same => by simp [groupBytes] at same
  | x :: xs, y :: ys, boundA, boundB, same => by
    simp only [groupBytes, List.cons.injEq] at same
    have hx := boundA x (by simp)
    have hy := boundB y (by simp)
    have head : x = y := by omega
    have tail := groupBytes_injective (fun g member => boundA g (List.mem_cons_of_mem _ member))
      (fun g member => boundB g (List.mem_cons_of_mem _ member)) same.2.2
    rw [head, tail]

/-- The identity bytes of a valid host are fewer than 2^32. -/
theorem hostBytes_bound {host : Host} (valid : host.valid = true) :
    host.bytes.length < 4294967296 := by
  cases host with
  | dns name =>
    simp only [Host.valid, dnsValid, Bool.and_eq_true, decide_eq_true_eq] at valid
    have bound := valid.1.1.1.1.1.2
    simp only [Host.bytes]
    omega
  | ipv4 octets =>
    simp only [Host.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [Host.bytes, valid.1]
    omega
  | ipv6 groups =>
    simp only [Host.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have count := valid.1.1
    match groups, count with
    | [_, _, _, _, _, _, _, _], _ => simp [Host.bytes, groupBytes]

/-- Valid hosts of the same kind with the same identity bytes are equal. -/
theorem hostBytes_injective {a b : Host} (validA : a.valid = true) (validB : b.valid = true)
    (sameTag : a.tag = b.tag) (same : a.bytes = b.bytes) : a = b := by
  cases a <;> cases b <;> simp only [Host.tag] at sameTag <;> try omega
  · simp only [Host.bytes] at same; rw [same]
  · simp only [Host.bytes] at same; rw [same]
  · simp only [Host.valid, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at validA validB
    simp only [Host.bytes] at same
    rw [groupBytes_injective validA.1.2 validB.1.2 same]

/-- Valid origins with the same identity input are the same origin under
the same fingerprint: the digest input names one endpoint in one network
boundary. -/
theorem identityInput_injective {a b : Origin} {first second : List Nat}
    (validA : a.valid = true) (validB : b.valid = true)
    (same : identityInput a first = identityInput b second) : a = b ∧ first = second := by
  obtain ⟨schemeA, hostA, portA⟩ := a
  obtain ⟨schemeB, hostB, portB⟩ := b
  simp only [Origin.valid, Bool.and_eq_true, decide_eq_true_eq] at validA validB
  simp only [identityInput, List.append_cancel_left_eq, List.cons.injEq] at same
  obtain ⟨schemeTag, hostTag, rest⟩ := same
  have schemes : schemeA = schemeB := by
    cases schemeA <;> cases schemeB <;> simp [Scheme.tag] at schemeTag <;> rfl
  have lengths := List.append_inj rest (by simp [u32])
  have sameLength : hostA.bytes.length = hostB.bytes.length :=
    u32_injective (hostBytes_bound validA.2) (hostBytes_bound validB.2) lengths.1
  have bodies := List.append_inj lengths.2 sameLength
  have hosts := hostBytes_injective validA.2 validB.2 hostTag bodies.1
  have tails := List.append_inj bodies.2 (by simp [u16])
  have ports : portA = portB := u16_injective (by omega) (by omega) tails.1
  exact ⟨by rw [schemes, hosts, ports], tails.2⟩

end Hub.Delivery.Endpoint
