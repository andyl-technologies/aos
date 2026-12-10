import Hub.Delivery.Address
import Hub.Retention.Text

/-!
# Endpoint origins

A route hangs off an endpoint: a scheme, a host, and an effective port that
clients connect to. Two spellings of one endpoint must never be two
endpoints, and one request authority must never satisfy two endpoints. This
module is the validator of an endpoint origin, its typed canonical form, the
bytes its identity digest is computed over, the check of an incoming
request against it, and the rule for which origins a network realm admits.

## Design

* **The canonical form is typed.** `Origin` holds a scheme, a host that is
  a DNS name, four IPv4 octets, or eight IPv6 groups, and the effective
  port, with the scheme's default filled in. Equality of endpoints is
  equality of this value; the text an operator typed is not stored.
* **The validator accepts one grammar and names each refusal.** `parse`
  reads `scheme://authority` with an optional single trailing `/`. It
  refuses any other scheme, credentials (`@`) in the authority, a path,
  query, or fragment, an IPv6 zone identifier, an IPv4-mapped IPv6 literal,
  port 0 or a port above 65535, a port with a leading zero, and an empty
  host. A DNS name is folded to lower case and must be at most 253
  characters of letter-digit-hyphen labels of 1 to 63 characters that
  neither begin nor end with a hyphen, with no trailing dot.
* **A host made of digits and dots is an IPv4 address or nothing.** It must
  be four decimal octets without leading zeros. A DNS name whose last label
  is a number, in decimal or with a `0x` prefix, is refused: a lenient URL
  parser reads `0x7f.1` as the address `127.0.0.1`, so accepting it as a
  name would give that address a second identity.
* **The identity input is self-delimiting.** `identityInput` is the domain
  tag, a scheme tag, a host-kind tag, the host length as four bytes, the
  host bytes, the port as two bytes, and the network boundary's 32-byte
  fingerprint. Distinct valid origins, or distinct fingerprints, give
  distinct inputs (`identityInput_injective`), so a digest collision
  between two endpoints would be a collision of the hash itself. The
  fingerprint keeps the same private address in two networks apart.
* **A request is checked against exactly one endpoint.** `validateRequest`
  parses the request authority under the scheme the listener actually
  used and requires the result to equal the endpoint. An HTTPS endpoint
  additionally requires verified TLS evidence of its own kind: the server
  name for a DNS host, a certificate IP subject alternative name for a
  literal. A cleartext request carrying TLS evidence is refused.
* **A realm admits an origin** (`admit`). In the public realm a literal
  address must be globally routable; a private address is an endpoint only
  inside a named network boundary. Cleartext HTTP needs an explicit
  acknowledgement, and is admitted only for anonymous public machine data
  or inside a boundary whose protected transport is currently observed, so
  no credential crosses unauthenticated cleartext.

## What an implementer must do

Convert an internationalized host to its ASCII form before calling `parse`;
a non-ASCII character is refused here. Store the typed origin. Compute the
endpoint digest as SHA-256 of `identityInput`. Call `validateRequest` with
the listener's real scheme and the TLS evidence of the validated handshake,
never with client-supplied forwarding headers. Call `admit` when an endpoint
is created and whenever its network policy revision changes.

## Assumptions

SHA-256 is collision resistant; the model proves only that its input is
unambiguous. TLS evidence handed to `validateRequest` comes from a validated
handshake or an authenticated forwarding hop.

## Theorems

* `parse_valid`, `parseAuthority_valid`: every accepted origin is valid:
  its port is in 1 to 65535 and its host satisfies its kind's rules.
* `authority_no_credentials`: an accepted authority contains no `@`.
* `authority_no_path`: an accepted authority contains no `/`, `?`, or `#`.
* `mapped_refused`: an IPv4-mapped IPv6 host is never accepted.
* `validate_spec`: an accepted request names exactly the endpoint under the
  listener's scheme, with matching TLS evidence for HTTPS and none for
  HTTP.
* `admit_public_global`: an origin admitted in the public realm is a DNS
  name or a globally routable literal.
* `admit_cleartext`: an admitted cleartext origin is acknowledged, and
  either serves only anonymous public machine data or sits inside a
  boundary with protected transport observed.
* `origin_examples`: canonical forms, including IPv6 compression.
* `refusal_examples`: each refusal reason.
* `identity_examples`: the layout of the identity input.

Supporting lemmas:

* `parseHost_valid`: an accepted host is valid.
* `parsePort_range`: an accepted port is from 1 to 65535.

That the canonical text parses back to the origin, and that the identity
input is unambiguous, are proved in `Hub.Delivery.EndpointIdentity`; the
IPv6 text round trip and the properties of the compressed run are proved in
`Hub.Delivery.Ipv6Text`.
-/

namespace Hub.Delivery.Endpoint

open Hub.Retention (Text text splitOn splitFirst join splitOn_join splitFirst_append
  splitFirst_clean mem_join)

/-! ## Origins -/

/-- The transport scheme. -/
inductive Scheme where
  /-- Cleartext HTTP. -/
  | http
  /-- HTTP over TLS. -/
  | https
  deriving DecidableEq, Repr

/-- The scheme's lower-case spelling. -/
def Scheme.text : Scheme → Text
  | .http => [104, 116, 116, 112]
  | .https => [104, 116, 116, 112, 115]

/-- The port used when the origin names none. -/
def Scheme.defaultPort : Scheme → Nat
  | .http => 80
  | .https => 443

/-- The scheme's tag in the identity input. -/
def Scheme.tag : Scheme → Nat
  | .http => 1
  | .https => 2

/-- A canonical host. -/
inductive Host where
  /-- A lower-case ASCII DNS name without a trailing dot. -/
  | dns (name : Text)
  /-- Four octets. -/
  | ipv4 (octets : List Nat)
  /-- Eight 16-bit groups. -/
  | ipv6 (groups : List Nat)
  deriving DecidableEq, Repr

/-- One canonical inbound origin. -/
structure Origin where
  /-- The transport scheme. -/
  scheme : Scheme
  /-- The typed host. -/
  host : Host
  /-- The effective port, with the scheme's default filled in. -/
  port : Nat
  deriving DecidableEq, Repr

/-- Why an origin or a request is refused. -/
inductive OriginError where
  /-- No `scheme://` prefix. -/
  | invalidUrl
  /-- A scheme other than `http` or `https`. -/
  | unsupportedScheme
  /-- No host. -/
  | missingHost
  /-- Port 0, above 65535, not decimal, or with a leading zero. -/
  | invalidPort
  /-- Credentials in the authority. -/
  | userInfo
  /-- A path, query, or fragment. -/
  | nonOriginComponents
  /-- A DNS name with a trailing dot. -/
  | trailingDot
  /-- A DNS name that breaks the label rules or ends in a number. -/
  | invalidDnsName
  /-- A host of digits and dots that is not four octets. -/
  | invalidIpv4
  /-- A malformed bracketed host. -/
  | invalidIpv6
  /-- An IPv6 zone identifier. -/
  | ipv6ZoneId
  /-- An IPv4-mapped IPv6 literal. -/
  | ipv4MappedIpv6
  /-- The request does not name this endpoint. -/
  | originMismatch
  /-- An HTTPS request without verified TLS evidence. -/
  | missingTlsIdentity
  /-- A cleartext request carrying TLS evidence. -/
  | unexpectedTlsIdentity
  /-- The TLS server name is not the endpoint's DNS name. -/
  | sniMismatch
  /-- The certificate's IP subject alternative name is not the endpoint's
  address. -/
  | ipSanMismatch
  deriving DecidableEq, Repr

/-! ## Numbers -/

/-- An ASCII digit. -/
def isDigit (c : Nat) : Bool :=
  decide (48 ≤ c) && decide (c ≤ 57)

/-- The number a digit string denotes. -/
def numberValue (digits : Text) : Nat :=
  digits.foldl (fun total c => total * 10 + (c - 48)) 0

/-- A decimal number without a leading zero. -/
def parseNumber : Text → Option Nat
  | [] => none
  | [d] => if isDigit d then some (d - 48) else none
  | d :: e :: rest =>
    if d ≠ 48 ∧ (d :: e :: rest).all isDigit = true then some (numberValue (d :: e :: rest))
    else none

/-- The decimal spelling of a number below 100000. -/
def decimal (n : Nat) : Text :=
  if n < 10 then [48 + n]
  else if n < 100 then [48 + n / 10, 48 + n % 10]
  else if n < 1000 then [48 + n / 100, 48 + n / 10 % 10, 48 + n % 10]
  else if n < 10000 then [48 + n / 1000, 48 + n / 100 % 10, 48 + n / 10 % 10, 48 + n % 10]
  else [48 + n / 10000 % 10, 48 + n / 1000 % 10, 48 + n / 100 % 10, 48 + n / 10 % 10, 48 + n % 10]

/-- A port: a number from 1 to 65535. -/
def parsePort (digits : Text) : Option Nat :=
  match parseNumber digits with
  | some port => if 1 ≤ port ∧ port ≤ 65535 then some port else none
  | none => none

/-! ## Hosts -/

/-- ASCII lower case. -/
def lower (c : Nat) : Nat :=
  if 65 ≤ c ∧ c ≤ 90 then c + 32 else c

/-- A lower-case letter, a digit, or a hyphen. -/
def isLdh (c : Nat) : Bool :=
  (decide (97 ≤ c) && decide (c ≤ 122)) || isDigit c || c == 45

/-- A character of a canonical DNS name. -/
def isDnsChar (c : Nat) : Bool :=
  isLdh c || c == 46

/-- A digit or a dot. -/
def isDigitOrDot (c : Nat) : Bool :=
  isDigit c || c == 46

/-- A label of 1 to 63 letter-digit-hyphen characters that neither begins
nor ends with a hyphen. -/
def labelValid (label : Text) : Bool :=
  !label.isEmpty && decide (label.length ≤ 63) && label.all isLdh && label.head? != some 45
    && label.getLast? != some 45

/-- A label a lenient parser reads as a number: all digits, or `0x…`. -/
def isNumericLabel (label : Text) : Bool :=
  label.all isDigit || [48, 120].isPrefixOf label

/-- Whether the last label is numeric. -/
def endsInNumber (name : Text) : Bool :=
  match (splitOn 46 name).getLast? with
  | some label => isNumericLabel label
  | none => false

/-- A canonical DNS name. -/
def dnsValid (name : Text) : Bool :=
  !name.isEmpty && decide (name.length ≤ 253) && name.all isDnsChar && !name.all isDigitOrDot
    && name.getLast? != some 46 && (splitOn 46 name).all labelValid && !endsInNumber name

/-- An octet: a number below 256 without a leading zero. -/
def parseOctet (digits : Text) : Option Nat :=
  match parseNumber digits with
  | some value => if value < 256 then some value else none
  | none => none

/-- Parses each piece, failing if any fails. -/
def parseAll (parseOne : Text → Option Nat) : List Text → Option (List Nat)
  | [] => some []
  | piece :: rest =>
    match parseOne piece, parseAll parseOne rest with
    | some value, some values => some (value :: values)
    | _, _ => none

/-- Four dotted decimal octets. -/
def parseV4 (value : Text) : Option (List Nat) :=
  match parseAll parseOctet (splitOn 46 value) with
  | some octets => if octets.length = 4 then some octets else none
  | none => none

/-- The value of a lower-case hexadecimal digit. -/
def hexValue (c : Nat) : Option Nat :=
  if 48 ≤ c ∧ c ≤ 57 then some (c - 48)
  else if 97 ≤ c ∧ c ≤ 102 then some (c - 87)
  else none

/-- One to four hexadecimal digits. -/
def parseGroup (digits : Text) : Option Nat :=
  if digits.isEmpty || decide (4 < digits.length) then none
  else
    digits.foldl (fun total c =>
      match total, hexValue c with
      | some value, some digit => some (value * 16 + digit)
      | _, _ => none) (some 0)

/-- Splits at the first `::`. -/
def splitDouble : Text → Text × Option Text
  | [] => ([], none)
  | [c] => ([c], none)
  | a :: b :: rest =>
    if a = 58 ∧ b = 58 then ([], some rest)
    else (a :: (splitDouble (b :: rest)).1, (splitDouble (b :: rest)).2)

/-- The groups of a colon-separated run. With `tail`, the last piece may be
a dotted IPv4 address, which stands for two groups. -/
def parseGroups (tail : Bool) (value : Text) : Option (List Nat) :=
  if value.isEmpty then some []
  else
    let pieces := splitOn 58 value
    match pieces.getLast? with
    | none => none
    | some last =>
      if tail && last.contains 46 then
        match parseAll parseGroup pieces.dropLast, parseV4 last with
        | some groups, some [a, b, c, d] => some (groups ++ [a * 256 + b, c * 256 + d])
        | _, _ => none
      else parseAll parseGroup pieces

/-- The eight groups of an IPv6 literal, without its brackets. -/
def parseV6 (inner : Text) : Option (List Nat) :=
  match splitDouble inner with
  | (whole, none) =>
    match parseGroups true whole with
    | some groups => if groups.length = 8 then some groups else none
    | none => none
  | (left, some right) =>
    if (splitDouble right).2.isSome then none
    else
      match parseGroups false left, parseGroups true right with
      | some before, some after =>
        if before.length + after.length ≤ 7 then
          some (before ++ List.replicate (8 - (before.length + after.length)) 0 ++ after)
        else none
      | _, _ => none

/-- Whether eight groups are an IPv4-mapped address. -/
def isMapped : List Nat → Bool
  | [0, 0, 0, 0, 0, 65535, _, _] => true
  | _ => false

/-- Whether a host satisfies the rules of its kind. -/
def Host.valid : Host → Bool
  | .dns name => dnsValid name
  | .ipv4 octets => octets.length == 4 && octets.all (fun octet => decide (octet < 256))
  | .ipv6 groups =>
    groups.length == 8 && groups.all (fun group => decide (group < 65536)) && !isMapped groups

/-- Whether an origin is valid: a real port and a valid host. -/
def Origin.valid (origin : Origin) : Bool :=
  decide (1 ≤ origin.port) && decide (origin.port ≤ 65535) && origin.host.valid

/-- Parses a host. `bracketed` says the text stood between `[` and `]`. -/
def parseHost (bracketed : Bool) (value : Text) : Except OriginError Host :=
  if bracketed then
    match parseV6 (value.map lower) with
    | none => .error .invalidIpv6
    | some groups =>
      if isMapped groups then .error .ipv4MappedIpv6
      else if (Host.ipv6 groups).valid then .ok (.ipv6 groups)
      else .error .invalidIpv6
  else if value.isEmpty then .error .missingHost
  else if (value.map lower).all isDigitOrDot then
    match parseV4 (value.map lower) with
    | some octets =>
      if (Host.ipv4 octets).valid then .ok (.ipv4 octets) else .error .invalidIpv4
    | none => .error .invalidIpv4
  else if (value.map lower).getLast? = some 46 then .error .trailingDot
  else if dnsValid (value.map lower) then .ok (.dns (value.map lower))
  else .error .invalidDnsName

/-- Splits an authority into its host text, whether it was bracketed, and
its port text. -/
def splitHostPort (authority : Text) : Except OriginError (Bool × Text × Option Text) :=
  match authority with
  | 91 :: rest =>
    match splitFirst 93 rest with
    | (_, none) => .error .invalidIpv6
    | (inner, some after) =>
      if inner.contains 37 then .error .ipv6ZoneId
      else
        match after with
        | [] => .ok (true, inner, none)
        | 58 :: digits => .ok (true, inner, some digits)
        | _ => .error .invalidIpv6
  | _ => .ok (false, (splitFirst 58 authority).1, (splitFirst 58 authority).2)

/-- Parses a request authority, or the authority of an origin, under a
scheme. -/
def parseAuthority (scheme : Scheme) (authority : Text) : Except OriginError Origin :=
  if authority.contains 64 then .error .userInfo
  else if authority.contains 47 || authority.contains 63 || authority.contains 35 then
    .error .nonOriginComponents
  else
    match splitHostPort authority with
    | .error reason => .error reason
    | .ok (bracketed, hostText, portText) =>
      match parseHost bracketed hostText with
      | .error reason => .error reason
      | .ok host =>
        match portText with
        | none => .ok ⟨scheme, host, scheme.defaultPort⟩
        | some digits =>
          match parsePort digits with
          | none => .error .invalidPort
          | some port => .ok ⟨scheme, host, port⟩

/-- The scheme a text names, ignoring case. -/
def parseScheme (value : Text) : Option Scheme :=
  if value.map lower = Scheme.http.text then some .http
  else if value.map lower = Scheme.https.text then some .https
  else none

/-- Parses an endpoint origin: `scheme://authority`, optionally followed by
one `/`. -/
def parse (raw : Text) : Except OriginError Origin :=
  match splitFirst 58 raw with
  | (_, none) => .error .invalidUrl
  | (schemeText, some rest) =>
    match parseScheme schemeText with
    | none => .error .unsupportedScheme
    | some scheme =>
      match rest with
      | 47 :: 47 :: after =>
        match splitFirst 47 after with
        | (authority, none) => parseAuthority scheme authority
        | (authority, some []) => parseAuthority scheme authority
        | (authority, some (_ :: _)) =>
          if authority.contains 64 then .error .userInfo else .error .nonOriginComponents
      | _ => .error .invalidUrl

/-! ## Rendering -/

/-- A lower-case hexadecimal digit. -/
def hexDigit (d : Nat) : Nat :=
  if d < 10 then 48 + d else 87 + d

/-- A group in lower-case hexadecimal without leading zeros. -/
def renderGroup (g : Nat) : Text :=
  if g < 16 then [hexDigit g]
  else if g < 256 then [hexDigit (g / 16), hexDigit (g % 16)]
  else if g < 4096 then [hexDigit (g / 256), hexDigit (g / 16 % 16), hexDigit (g % 16)]
  else [hexDigit (g / 4096 % 16), hexDigit (g / 256 % 16), hexDigit (g / 16 % 16),
    hexDigit (g % 16)]

/-- The number of zero groups at the front. -/
def zeroRun (groups : List Nat) : Nat :=
  (groups.takeWhile (· == 0)).length

/-- The start and length of the longest run of zero groups, the first one
on a tie. -/
def longestRun (groups : List Nat) : Nat × Nat :=
  (List.range groups.length).foldl (fun best start =>
    if best.2 < zeroRun (groups.drop start) then (start, zeroRun (groups.drop start)) else best)
    (0, 0)

/-- Eight groups in the shortest standard form: the longest run of two or
more zero groups becomes `::`. -/
def renderV6 (groups : List Nat) : Text :=
  let run := longestRun groups
  if run.2 < 2 then join [58] (groups.map renderGroup)
  else
    join [58] ((groups.take run.1).map renderGroup) ++ [58, 58]
      ++ join [58] ((groups.drop (run.1 + run.2)).map renderGroup)

/-- The host as it appears in an authority; IPv6 is bracketed. -/
def renderHost : Host → Text
  | .dns name => name
  | .ipv4 octets => join [46] (octets.map decimal)
  | .ipv6 groups => 91 :: renderV6 groups ++ [93]

/-- The port suffix: nothing for the scheme's default port. -/
def renderPort (origin : Origin) : Text :=
  if origin.port = origin.scheme.defaultPort then [] else 58 :: decimal origin.port

/-- The authority of the canonical origin. -/
def renderAuthority (origin : Origin) : Text :=
  renderHost origin.host ++ renderPort origin

/-- The canonical origin text. -/
def render (origin : Origin) : Text :=
  origin.scheme.text ++ 58 :: 47 :: 47 :: renderAuthority origin

/-! ## The identity input -/

/-- A length as four big-endian bytes. -/
def u32 (n : Nat) : List Nat :=
  [n / 16777216 % 256, n / 65536 % 256, n / 256 % 256, n % 256]

/-- A port as two big-endian bytes. -/
def u16 (n : Nat) : List Nat :=
  [n / 256 % 256, n % 256]

/-- IPv6 groups as bytes. -/
def groupBytes : List Nat → List Nat
  | [] => []
  | group :: rest => group / 256 % 256 :: group % 256 :: groupBytes rest

/-- The host-kind tag. -/
def Host.tag : Host → Nat
  | .dns _ => 1
  | .ipv4 _ => 2
  | .ipv6 _ => 3

/-- The host's identity bytes: the name, the four octets, or the sixteen
address bytes. -/
def Host.bytes : Host → List Nat
  | .dns name => name
  | .ipv4 octets => octets
  | .ipv6 groups => groupBytes groups

/-- The domain-separation tag, `aos-hub-delivery-endpoint-v1` and a zero
byte. -/
def identityDomain : List Nat :=
  text "aos-hub-delivery-endpoint-v1" ++ [0]

/-- The bytes the endpoint digest is computed over, for one network
boundary fingerprint. -/
def identityInput (origin : Origin) (fingerprint : List Nat) : List Nat :=
  identityDomain ++ origin.scheme.tag :: origin.host.tag :: (u32 origin.host.bytes.length
    ++ (origin.host.bytes ++ (u16 origin.port ++ fingerprint)))

/-! ## Requests -/

/-- TLS identity evidence from a validated handshake. -/
inductive TlsIdentity where
  /-- The server name of a certificate-validating handshake. -/
  | dnsSni (name : Text)
  /-- An IP subject alternative name of the validated certificate. -/
  | ipSan (address : Host)
  deriving DecidableEq, Repr

/-- Whether TLS evidence identifies a host: a server name for a DNS host,
compared without case; an identical address for a literal. -/
def tlsMatches (host : Host) (identity : TlsIdentity) : Bool :=
  match host, identity with
  | .dns expected, .dnsSni name => dnsValid (name.map lower) && name.map lower == expected
  | .dns _, .ipSan _ => false
  | _, .dnsSni _ => false
  | literal, .ipSan address => address == literal

/-- The refusal for TLS evidence that does not match. -/
def tlsMismatch : Host → OriginError
  | .dns _ => .sniMismatch
  | _ => .ipSanMismatch

/-- Verifies an incoming request against an endpoint: the listener's real
scheme, the request authority, and the TLS evidence. -/
def validateRequest (endpoint : Origin) (listener : Scheme) (authority : Text)
    (tls : Option TlsIdentity) : Except OriginError Unit :=
  match parseAuthority listener authority with
  | .error reason => .error reason
  | .ok request =>
    if request ≠ endpoint then .error .originMismatch
    else
      match endpoint.scheme, tls with
      | .http, none => .ok ()
      | .http, some _ => .error .unexpectedTlsIdentity
      | .https, none => .error .missingTlsIdentity
      | .https, some identity =>
        if tlsMatches endpoint.host identity then .ok () else .error (tlsMismatch endpoint.host)

/-! ## Realm admission -/

/-- The network realm an endpoint belongs to. -/
inductive Realm where
  /-- Reachable from the public Internet. -/
  | publicInternet
  /-- A named private network boundary. -/
  | boundary (id : Nat)
  deriving DecidableEq, Repr

/-- What the endpoint's network policy revision says. -/
structure Posture where
  /-- The realm. -/
  realm : Realm
  /-- Whether the operator explicitly acknowledged cleartext HTTP. -/
  cleartextAcknowledged : Bool
  /-- Whether the boundary's protected-transport assertion is currently
  observed. -/
  protectedTransport : Bool
  /-- Whether every route of the endpoint serves only anonymous public
  machine data, so no credential or capability travels over it. -/
  anonymousMachineOnly : Bool
  deriving DecidableEq, Repr

/-- Why a realm does not admit an origin. -/
inductive AdmitError where
  /-- The origin is not valid. -/
  | invalidOrigin
  /-- A literal address that is not globally routable, in the public realm. -/
  | nonGlobalLiteral
  /-- Cleartext HTTP without the operator's acknowledgement. -/
  | cleartextNotAcknowledged
  /-- Cleartext HTTP that could carry a credential without observed
  protected transport. -/
  | cleartextUnprotected
  deriving DecidableEq, Repr

/-- Whether a host is a DNS name or a globally routable literal. -/
def Host.isGlobal : Host → Bool
  | .dns _ => true
  | .ipv4 octets => isGlobalV4 octets
  | .ipv6 groups => isGlobalV6 groups

/-- Whether cleartext is protected enough: only anonymous public machine
data, or a boundary whose protected transport is observed. -/
def Posture.cleartextSafe (posture : Posture) : Bool :=
  posture.anonymousMachineOnly ||
    (posture.realm != .publicInternet && posture.protectedTransport)

/-- Decides whether a realm admits an origin. -/
def admit (origin : Origin) (posture : Posture) : Except AdmitError Unit :=
  if !origin.valid then .error .invalidOrigin
  else if posture.realm == .publicInternet && !origin.host.isGlobal then .error .nonGlobalLiteral
  else if origin.scheme == .http && !posture.cleartextAcknowledged then
    .error .cleartextNotAcknowledged
  else if origin.scheme == .http && !posture.cleartextSafe then .error .cleartextUnprotected
  else .ok ()

/-! ## Validity of accepted origins -/

/-- An accepted host is valid. -/
theorem parseHost_valid {bracketed : Bool} {value : Text} {host : Host}
    (accepted : parseHost bracketed value = .ok host) : host.valid = true := by
  simp only [parseHost] at accepted
  split at accepted
  · split at accepted
    · simp at accepted
    · split at accepted
      · simp at accepted
      · split at accepted
        · rename_i holds
          simp only [Except.ok.injEq] at accepted
          rw [← accepted]; exact holds
        · simp at accepted
  · split at accepted
    · simp at accepted
    · split at accepted
      · split at accepted
        · split at accepted
          · rename_i holds
            simp only [Except.ok.injEq] at accepted
            rw [← accepted]; exact holds
          · simp at accepted
        · simp at accepted
      · split at accepted
        · simp at accepted
        · split at accepted
          · rename_i holds
            simp only [Except.ok.injEq] at accepted
            rw [← accepted]; exact holds
          · simp at accepted

/-- An accepted port is from 1 to 65535. -/
theorem parsePort_range {digits : Text} {port : Nat} (accepted : parsePort digits = some port) :
    1 ≤ port ∧ port ≤ 65535 := by
  simp only [parsePort] at accepted
  split at accepted
  · split at accepted
    · rename_i range
      simp only [Option.some.injEq] at accepted
      rw [← accepted]; exact range
    · simp at accepted
  · simp at accepted

/-- An accepted authority gives a valid origin under the given scheme. -/
theorem parseAuthority_valid {scheme : Scheme} {authority : Text} {origin : Origin}
    (accepted : parseAuthority scheme authority = .ok origin) :
    origin.valid = true ∧ origin.scheme = scheme := by
  simp only [parseAuthority] at accepted
  split at accepted
  · simp at accepted
  · split at accepted
    · simp at accepted
    · split at accepted
      · simp at accepted
      · split at accepted
        · simp at accepted
        · rename_i host hostAccepted
          have hostValid := parseHost_valid hostAccepted
          split at accepted
          · simp only [Except.ok.injEq] at accepted
            rw [← accepted]
            refine ⟨?_, rfl⟩
            cases scheme <;> simp [Origin.valid, Scheme.defaultPort, hostValid]
          · split at accepted
            · simp at accepted
            · rename_i port portAccepted
              have range := parsePort_range portAccepted
              simp only [Except.ok.injEq] at accepted
              rw [← accepted]
              exact ⟨by simp [Origin.valid, hostValid, range.1, range.2], rfl⟩

/-- An accepted authority contains no `@`: credentials are never part of an
endpoint or of a request authority. -/
theorem authority_no_credentials {scheme : Scheme} {authority : Text} {origin : Origin}
    (accepted : parseAuthority scheme authority = .ok origin) : (64 : Nat) ∉ authority := by
  simp only [parseAuthority] at accepted
  split at accepted
  · simp at accepted
  · rename_i absent
    simpa using absent

/-- An accepted authority contains no `/`, `?`, or `#`. -/
theorem authority_no_path {scheme : Scheme} {authority : Text} {origin : Origin}
    (accepted : parseAuthority scheme authority = .ok origin) :
    (47 : Nat) ∉ authority ∧ (63 : Nat) ∉ authority ∧ (35 : Nat) ∉ authority := by
  simp only [parseAuthority] at accepted
  split at accepted
  · simp at accepted
  · split at accepted
    · simp at accepted
    · rename_i absent
      simpa [not_or, and_assoc] using absent

/-- Every accepted origin is valid. -/
theorem parse_valid {raw : Text} {origin : Origin} (accepted : parse raw = .ok origin) :
    origin.valid = true := by
  simp only [parse] at accepted
  split at accepted
  · simp at accepted
  · split at accepted
    · simp at accepted
    · split at accepted
      · split at accepted
        · exact (parseAuthority_valid accepted).1
        · exact (parseAuthority_valid accepted).1
        · split at accepted <;> simp at accepted
      · simp at accepted

/-- An IPv4-mapped IPv6 host is never accepted, so an IPv4 endpoint has no
IPv6 alias. -/
theorem mapped_refused {bracketed : Bool} {value : Text} {groups : List Nat}
    (accepted : parseHost bracketed value = .ok (.ipv6 groups)) : isMapped groups = false := by
  have valid := parseHost_valid accepted
  simp only [Host.valid, Bool.and_eq_true, Bool.not_eq_true'] at valid
  exact valid.2

/-! ## Requests and admission -/

/-- An accepted request names exactly the endpoint under the listener's
scheme. For an HTTPS endpoint it carries TLS evidence that identifies the
endpoint's host; for an HTTP endpoint it carries none. -/
theorem validate_spec {endpoint : Origin} {listener : Scheme} {authority : Text}
    {tls : Option TlsIdentity}
    (accepted : validateRequest endpoint listener authority tls = .ok ()) :
    parseAuthority listener authority = .ok endpoint ∧ endpoint.scheme = listener ∧
      (endpoint.scheme = .http → tls = none) ∧
      (endpoint.scheme = .https →
        ∃ identity, tls = some identity ∧ tlsMatches endpoint.host identity = true) := by
  simp only [validateRequest] at accepted
  split at accepted
  · simp at accepted
  · rename_i request parsed
    split at accepted
    · simp at accepted
    · rename_i same
      have equal : request = endpoint := Decidable.of_not_not same
      rw [equal] at parsed
      refine ⟨parsed, (parseAuthority_valid parsed).2, ?_, ?_⟩
      · intro isHttp
        split at accepted <;> simp_all
      · intro isHttps
        split at accepted
        · simp_all
        · simp_all
        · simp at accepted
        · rename_i identity _
          split at accepted
          · rename_i holds
            exact ⟨identity, rfl, holds⟩
          · simp at accepted

/-- An origin admitted in the public realm is a DNS name or a globally
routable literal address: a private, loopback, or link-local literal is an
endpoint only inside a named boundary. -/
theorem admit_public_global {origin : Origin} {posture : Posture}
    (admitted : admit origin posture = .ok ()) (isPublic : posture.realm = .publicInternet) :
    origin.valid = true ∧ origin.host.isGlobal = true := by
  simp only [admit] at admitted
  split at admitted
  · simp at admitted
  · rename_i valid
    split at admitted
    · simp at admitted
    · rename_i global
      refine ⟨by simpa using valid, ?_⟩
      simpa [isPublic] using global

/-- An admitted cleartext origin was acknowledged by the operator, and it
either serves only anonymous public machine data or sits in a named
boundary whose protected transport is observed. No credential crosses
unauthenticated cleartext. -/
theorem admit_cleartext {origin : Origin} {posture : Posture}
    (admitted : admit origin posture = .ok ()) (cleartext : origin.scheme = .http) :
    posture.cleartextAcknowledged = true ∧
      (posture.anonymousMachineOnly = true ∨
        (posture.realm ≠ .publicInternet ∧ posture.protectedTransport = true)) := by
  simp only [admit] at admitted
  split at admitted
  · simp at admitted
  · split at admitted
    · simp at admitted
    · split at admitted
      · simp at admitted
      · rename_i acknowledged
        split at admitted
        · simp at admitted
        · rename_i safe
          simp only [cleartext, beq_self_eq_true, Bool.true_and, Bool.not_eq_true',
            Bool.not_eq_false] at acknowledged safe
          refine ⟨acknowledged, ?_⟩
          simpa [Posture.cleartextSafe] using safe

/-! ## Examples -/

/-- The canonical text of an accepted origin, or nothing. -/
def canonical (literal : String) : Option Text :=
  match parse (text literal) with
  | .ok origin => some (render origin)
  | .error _ => none

/-- The refusal reason of a literal, or nothing if it is accepted. -/
def refusal (literal : String) : Option OriginError :=
  match parse (text literal) with
  | .ok _ => none
  | .error reason => some reason

/-- Canonical forms: the scheme and host are folded to lower case, a default
port is dropped and any other kept, a trailing slash is dropped, and IPv6 is
written in its shortest standard form. -/
theorem origin_examples :
    canonical "HTTPS://Example.COM:443/" = some (text "https://example.com") ∧
      canonical "https://example.com:8443" = some (text "https://example.com:8443") ∧
      canonical "http://192.0.2.10:8080" = some (text "http://192.0.2.10:8080") ∧
      canonical "https://[2001:DB8:0:0:0:0:0:1]" = some (text "https://[2001:db8::1]") ∧
      canonical "https://[2001:db8::1]:8443" = some (text "https://[2001:db8::1]:8443") ∧
      canonical "http://[fd00:acde::20]:8080" = some (text "http://[fd00:acde::20]:8080") ∧
      canonical "https://[::1]" = some (text "https://[::1]") ∧
      canonical "https://[1:0:0:2:0:0:0:3]" = some (text "https://[1:0:0:2::3]") ∧
      canonical "https://xn--bcher-kva.example" = some (text "https://xn--bcher-kva.example") := by
  decide

/-- Each refusal, with its reason. -/
theorem refusal_examples :
    refusal "ftp://example.com" = some .unsupportedScheme ∧
      refusal "https://user@example.com" = some .userInfo ∧
      refusal "https://user:secret@example.com/path" = some .userInfo ∧
      refusal "https://example.com/path" = some .nonOriginComponents ∧
      refusal "https://example.com/?query=yes" = some .nonOriginComponents ∧
      refusal "https://example.com#fragment" = some .nonOriginComponents ∧
      refusal "https://example.com./" = some .trailingDot ∧
      refusal "https://bad_name.example/" = some .invalidDnsName ∧
      refusal "https://-bad.example/" = some .invalidDnsName ∧
      refusal "https://bad-.example/" = some .invalidDnsName ∧
      refusal "https://example.com:0/" = some .invalidPort ∧
      refusal "https://example.com:0443" = some .invalidPort ∧
      refusal "https://example.com:65536" = some .invalidPort ∧
      refusal "https://[::ffff:192.0.2.1]/" = some .ipv4MappedIpv6 ∧
      refusal "https://[::ffff:c000:201]/" = some .ipv4MappedIpv6 ∧
      refusal "https://[fe80::1%25eth0]/" = some .ipv6ZoneId ∧
      refusal "https://0x7f.1" = some .invalidDnsName ∧
      refusal "https://127.1" = some .invalidIpv4 ∧
      refusal "https://010.0.0.1" = some .invalidIpv4 ∧
      refusal "https://" = some .missingHost ∧
      refusal "example.com" = some .invalidUrl := by
  decide

/-- The identity input of `http://192.0.2.10:8080` under a fingerprint: the
domain tag, scheme tag 1, host tag 2, length 4, the four octets, port
`1F 90`, then the fingerprint. -/
theorem identity_examples :
    identityInput ⟨.http, .ipv4 [192, 0, 2, 10], 8080⟩ [7, 7] =
      identityDomain ++ [1, 2, 0, 0, 0, 4, 192, 0, 2, 10, 0x1F, 0x90, 7, 7] ∧
    (identityInput ⟨.https, .dns (text "example.com"), 443⟩ []).drop identityDomain.length =
      [2, 1, 0, 0, 0, 11] ++ text "example.com" ++ [1, 187] := by
  decide

end Hub.Delivery.Endpoint
