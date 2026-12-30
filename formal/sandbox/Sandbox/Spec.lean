import Sandbox.Addr

/-!
# The sandbox spec

Everything persistent about a sandbox that its owner chose is in its spec.
The daemon stores it as one file in the sandbox directory (`Layout`), reads
it at every request, and renders the unit, the firewall chain, and every
helper invocation from it. Nothing else remembers a choice.

A spec is JSON on disk and on the wire, with the field names of the
structures below. `Spec.problems` is the whole validation: the daemon runs it
when a spec is created or changed and again at every start, and refuses the
request with the problems found. The theorems state what a spec without
problems guarantees, which later modules rely on:

* every name in it is a `Text.validName` and names of one kind are distinct
  (`valid_attachments`, `valid_secrets`);
* an export is only ever attached read-only (`valid_exports_read_only`);
* every port is a real port (`valid_ports`);
* every count is within a fixed bound (`valid_bounds`), so the unit, the
  firewall chain, and credential memory are bounded whatever a spec asks.

What a spec may *ask for* is limited separately by the host policy
(`HostPolicy`), which is the administrator's choice; the limits here are the
design's and cannot be raised.

The spec holds no secret value, no owner, no identifier, and no grant list:
those live beside it (`Layout`), so copying a spec never copies authority.
-/

namespace Sandbox.Spec

open Text Addr

/-- A transport protocol a network rule may name. -/
inductive Proto where
  | tcp
  | udp
  deriving Repr, DecidableEq

/-- What a network rule allows the sandbox to reach. -/
inductive Target where
  /-- An address range. -/
  | cidr (range : Cidr)
  /-- Every address outside `Addr.reserved`. -/
  | internet
  /-- Another sandbox, by identifier. The CLI resolves a name to it once. -/
  | sandbox (id : Nat)
  deriving Repr, DecidableEq

/-- One allowed destination. No port means every port, and ICMP echo. No
protocol means TCP and UDP. -/
structure Allow where
  target : Target
  port : Option Nat
  proto : Option Proto
  deriving Repr, DecidableEq

/-- One published port: a host address and port that connect to a TCP port on
the sandbox's loopback. -/
structure Publish where
  hostAddress : Nat
  hostPort : Nat
  sandboxPort : Nat
  deriving Repr, DecidableEq

/-- The network part of a spec. -/
structure Network where
  /-- Whether the sandbox may query the host's DNS stub. -/
  dns : Bool
  allow : List Allow
  publish : List Publish
  /-- Optional hostname allowlist patterns (`host` or `*.suffix`) enforced by `aos-net-proxy`. -/
  hostAllowlist : List Text := []
  /-- When `true`, external egress (`internet` and `cidr` rules) is authorized
  exclusively through `aos-net-proxy` (`CONNECT` / fetch proxy) and direct
  forwarding rules are omitted from `e_<ID>`. -/
  proxyOnly : Bool := false
  deriving Repr, DecidableEq

/-- What an attachment shows at `/mnt/NAME`. -/
inductive AttachSource where
  /-- A host directory. -/
  | host (path : Text)
  /-- An export of another sandbox of the same owner. -/
  | export (exporter : Nat) (name : Text)
  /-- A content-addressed Terrane tree exposure (pinned commit or following ref). -/
  | terrane (ref : Text) (domain : Text) (subpath : Text) (follow : Bool)
  deriving Repr, DecidableEq

/-- One attachment. -/
structure Attachment where
  name : Text
  source : AttachSource
  /-- Whether the sandbox may write it. Never set for an export. -/
  write : Bool
  /-- Whether execution from the mount is disabled (`MS_NOEXEC`). -/
  noexec : Bool := false
  deriving Repr, DecidableEq

/-- Where a secret's value comes from. -/
inductive SecretSource where
  /-- A host file, read as the owner at every start. -/
  | file (path : Text)
  /-- A value the starting client sends with each start request. -/
  | supplied
  deriving Repr, DecidableEq

/-- One secret reference. The value appears at `/run/host/credentials/NAME`. -/
structure Secret where
  name : Text
  source : SecretSource
  /-- An environment variable commands also receive the value in. -/
  env : Option Text
  deriving Repr, DecidableEq

/-- One forwarded Unix socket, such as an SSH agent. It appears at
`/run/host/sockets/NAME`; connections reach `path` as the owner. -/
structure Socket where
  name : Text
  path : Text
  /-- An environment variable commands receive the in-sandbox path in. -/
  env : Option Text
  deriving Repr, DecidableEq

/-- One build cache: a private writable layer mounted at `path`, over an
optional read-only host directory. -/
structure Cache where
  path : Text
  seed : Option Text
  deriving Repr, DecidableEq

/-- Resource limits. -/
structure Limits where
  /-- Memory, in bytes (`MemoryMax=`). -/
  memory : Nat
  /-- CPU time, in percent of one CPU (`CPUQuota=`). -/
  cpu : Nat
  /-- Tasks (`TasksMax=`). -/
  tasks : Nat
  /-- Disk, in bytes: the XFS project quota. -/
  disk : Nat
  deriving Repr, DecidableEq

/-- PID 1 initialization mode inside a sandbox. -/
inductive InitMode where
  /-- Full guest `systemd` PID 1 (default). -/
  | systemd
  /-- Direct-PID-1 ephemeral build/action mode (`aos-sbx-init --ephemeral`). -/
  | ephemeral
  deriving Repr, DecidableEq

/-- A sandbox's spec. -/
structure Spec where
  /-- The schema version; always 1. -/
  version : Nat
  /-- The name its owner uses for it. Unique among that owner's sandboxes. -/
  name : Text
  /-- The store path of the read-only base image. -/
  base : Text
  /-- The store paths the sandbox asked for. -/
  roots : List Text
  limits : Limits
  /-- Whether `/dev/fuse` is allowed. -/
  fuse : Bool
  /-- Whether opt-in, host-policy-gated `/dev/kvm` passthrough is requested. -/
  kvm : Bool := false
  network : Network
  attachments : List Attachment
  secrets : List Secret
  sockets : List Socket
  caches : List Cache
  /-- The user and group commands run as by default, as the sandbox sees
  them. -/
  user : Nat
  group : Nat
  /-- The directory commands start in by default. -/
  workdir : Text
  /-- Environment variables every command receives. -/
  env : List (Text × Text)
  /-- PID 1 initialization mode (`systemd` or `ephemeral`). -/
  initMode : InitMode := .systemd
  /-- Maximum remaining nesting depth (`> 0` exposes `/run/host/sandbox.sock`). -/
  nestingMaxDepth : Nat := 0
  /-- Whether `aos-build-broker` sockets are mounted and `/nix/store` is read-only. -/
  nestingBuildBroker : Bool := false
  /-- Host-assigned parent sandbox identifier, if nested. -/
  nestingParent : Option Nat := none

/-! ## Bounds

Fixed by the design, not by policy. -/

def maxRoots : Nat := 4096
def maxAllow : Nat := 64
def maxPublish : Nat := 16
def maxHostAllowlist : Nat := 64
def maxAttachments : Nat := 32
def maxSecrets : Nat := 16
def maxSockets : Nat := 8
def maxCaches : Nat := 16
def maxEnv : Nat := 512

/-- The most bytes one secret value may have. -/
def maxSecretBytes : Nat := 65536

/-- The least memory limit, in bytes: below it nspawn itself cannot start. -/
def minMemory : Nat := 67108864

/-! ## Validation -/

/-- Whether a number is a usable port. -/
def validPort (port : Nat) : Bool :=
  decide (1 ≤ port ∧ port ≤ 65535)

/-- Whether a character may appear in a store path's name. -/
def storeChar (c : Char) : Bool :=
  c.isAlphanum || c == '+' || c == '-' || c == '.' || c == '_' || c == '?' || c == '='

/-- Whether text is a top-level store path: `/nix/store/` and one name. -/
def validStorePath (text : Text) : Bool :=
  match splitOn '/' text with
  | [[], dir, store, name] =>
    dir == t!"nix" && store == t!"store" && !name.isEmpty && name.all storeChar &&
      name.head? != some '.' && decide (name.length ≤ 211)
  | _ => false

/-- Whether text is an environment variable name. -/
def validEnvName (text : Text) : Bool :=
  match text with
  | [] => false
  | c :: cs =>
    (c.isUpper || c == '_') && cs.all (fun c => c.isUpper || c.isDigit || c == '_') &&
      decide (text.length ≤ 128)

/-- Whether text can be an environment variable's value. -/
def validEnvValue (text : Text) : Bool :=
  text.all (fun c => c != '\x00') && decide (text.length ≤ 4096)

/-- In-sandbox directories a cache may not be mounted on or under: they are
the design's own mount points. -/
def reservedDirs : List Text :=
  [t!"/nix", t!"/mnt", t!"/work", t!"/run", t!"/proc", t!"/sys", t!"/dev"]

/-- Whether a normalized DNS hostname label string is syntactically valid. -/
def validHostNameText (cs : Text) : Bool :=
  !cs.isEmpty &&
    decide (cs.length ≤ 253) &&
    cs.all (fun c => ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') ||
      ('0' ≤ c && c ≤ '9') || c == '-' || c == '.') &&
    cs.head? != some '.' &&
    cs.getLast? != some '.' &&
    !(splitOn '.' cs).any (·.isEmpty)

/-- Whether `pattern` is a valid exact (`github.com`) or suffix-wildcard
(`*.crates.io`) hostname allowlist pattern. -/
def validHostPattern (pattern : Text) : Bool :=
  match pattern with
  | '*' :: '.' :: rest => validHostNameText rest && rest.contains '.'
  | _ => validHostNameText pattern

/-- Whether a cache may be mounted at a path. -/
def validCachePath (path : Text) : Bool :=
  validPath path && !reservedDirs.any fun dir => beneath dir path

/-- A reason a spec is refused. Each is reported to the client by name, with
the offending name or index. -/
inductive Problem where
  | version
  | name
  | base
  | root (path : Text)
  | tooManyRoots
  | memory
  | cpu
  | tasks
  | user
  | workdir
  | env (name : Text)
  | tooManyEnv
  | allowRange (index : Nat)
  | allowPort (index : Nat)
  | tooManyAllow
  | publishPort (index : Nat)
  | duplicatePublish
  | tooManyPublish
  | hostAllowlist (index : Nat)
  | tooManyHostAllowlist
  | attachmentName (name : Text)
  | attachmentPath (name : Text)
  | attachmentExport (name : Text)
  | exportWritable (name : Text)
  | attachmentTerrane (name : Text)
  | terraneWritable (name : Text)
  | duplicateAttachment
  | tooManyAttachments
  | secretName (name : Text)
  | secretPath (name : Text)
  | secretEnv (name : Text)
  | duplicateSecret
  | tooManySecrets
  | socketName (name : Text)
  | socketPath (name : Text)
  | socketEnv (name : Text)
  | duplicateSocket
  | tooManySockets
  | cachePath (path : Text)
  | cacheSeed (path : Text)
  | duplicateCache
  | tooManyCaches
  deriving Repr, DecidableEq

/-- A problem as it appears in a reply's `problems`: `{"problem": NAME}` or
`{"problem": NAME, "subject": TEXT}`, where the subject is the offending name,
path, or index. -/
def Problem.code : Problem → Text × Option Text
  | .version => (t!"version", none)
  | .name => (t!"name", none)
  | .base => (t!"base", none)
  | .root subject => (t!"root", some subject)
  | .tooManyRoots => (t!"tooManyRoots", none)
  | .memory => (t!"memory", none)
  | .cpu => (t!"cpu", none)
  | .tasks => (t!"tasks", none)
  | .user => (t!"user", none)
  | .workdir => (t!"workdir", none)
  | .env subject => (t!"env", some subject)
  | .tooManyEnv => (t!"tooManyEnv", none)
  | .allowRange index => (t!"allowRange", some (decimal index))
  | .allowPort index => (t!"allowPort", some (decimal index))
  | .tooManyAllow => (t!"tooManyAllow", none)
  | .publishPort index => (t!"publishPort", some (decimal index))
  | .duplicatePublish => (t!"duplicatePublish", none)
  | .tooManyPublish => (t!"tooManyPublish", none)
  | .hostAllowlist index => (t!"hostAllowlist", some (decimal index))
  | .tooManyHostAllowlist => (t!"tooManyHostAllowlist", none)
  | .attachmentName subject => (t!"attachmentName", some subject)
  | .attachmentPath subject => (t!"attachmentPath", some subject)
  | .attachmentExport subject => (t!"attachmentExport", some subject)
  | .exportWritable subject => (t!"exportWritable", some subject)
  | .attachmentTerrane subject => (t!"attachmentTerrane", some subject)
  | .terraneWritable subject => (t!"terraneWritable", some subject)
  | .duplicateAttachment => (t!"duplicateAttachment", none)
  | .tooManyAttachments => (t!"tooManyAttachments", none)
  | .secretName subject => (t!"secretName", some subject)
  | .secretPath subject => (t!"secretPath", some subject)
  | .secretEnv subject => (t!"secretEnv", some subject)
  | .duplicateSecret => (t!"duplicateSecret", none)
  | .tooManySecrets => (t!"tooManySecrets", none)
  | .socketName subject => (t!"socketName", some subject)
  | .socketPath subject => (t!"socketPath", some subject)
  | .socketEnv subject => (t!"socketEnv", some subject)
  | .duplicateSocket => (t!"duplicateSocket", none)
  | .tooManySockets => (t!"tooManySockets", none)
  | .cachePath subject => (t!"cachePath", some subject)
  | .cacheSeed subject => (t!"cacheSeed", some subject)
  | .duplicateCache => (t!"duplicateCache", none)
  | .tooManyCaches => (t!"tooManyCaches", none)

/-- One check: no problem when it holds. -/
def need (ok : Bool) (problem : Problem) : List Problem :=
  if ok then [] else [problem]

theorem need_nil {ok : Bool} {problem : Problem} : need ok problem = [] ↔ ok = true := by
  cases ok <;> simp [need]

/-- The index of each element. -/
def indexed {α : Type} (items : List α) : List (Nat × α) :=
  (List.range items.length).zip items

def Allow.problems (index : Nat) (allow : Allow) : List Problem :=
  need (match allow.target with
        | .cidr range => range.valid
        | _ => true) (.allowRange index) ++
  need (match allow.port with
        | some port => validPort port
        | none => true) (.allowPort index)

def Publish.problems (index : Nat) (publish : Publish) : List Problem :=
  need (decide (publish.hostAddress < space) && validPort publish.hostPort &&
    validPort publish.sandboxPort) (.publishPort index)

/-- Whether `domain` is a valid Terrane disclosure domain (`public` or
`private/<name>`, matching `Terrane.Format.Keys`). -/
def validTerraneDomain (domain : Text) : Bool :=
  if domain == t!"public" then true
  else
    match domain with
    | 'p' :: 'r' :: 'i' :: 'v' :: 'a' :: 't' :: 'e' :: '/' :: rest => validName rest
    | _ => false

/-- Whether `ref` is a valid Terrane ref name or commit digest (non-empty
printable ASCII with no whitespace, leading/trailing `/`, empty segments, or
`.`/`..` traversal segments). -/
def validTerraneRef (ref : Text) : Bool :=
  !ref.isEmpty &&
    ref.all (fun c => 33 ≤ c.toNat && c.toNat ≤ 126) &&
    validPath ('/' :: ref)

/-- Whether `subpath` is empty or a clean relative subpath within a Terrane tree. -/
def validSubpath (subpath : Text) : Bool :=
  if subpath.isEmpty then true
  else validTerraneRef subpath

/-- Splits `text` at the first occurrence of `sep`. -/
def splitFirstChar (sep : Char) : Text → Option (Text × Text)
  | [] => none
  | c :: cs =>
    if c == sep then some ([], cs)
    else (splitFirstChar sep cs).map fun (before, after) => (c :: before, after)

/-- Whether a Terrane base-image ref fragment is a clean ref name or a `blake3:<digest>`. -/
def validBaseRefFragment (ref : Text) : Bool :=
  validTerraneRef ref &&
    match splitFirstChar ':' ref with
    | none => true
    | some (scheme, rest) => scheme == t!"blake3" && !rest.isEmpty && !rest.contains ':'

/-- Parses a Terrane base specifier `terrane:[<domain>:]<ref>` into `(domain, ref)`. -/
def parseTerraneBase (raw : Text) : Option (Text × Text) :=
  match raw with
  | 't' :: 'e' :: 'r' :: 'r' :: 'a' :: 'n' :: 'e' :: ':' :: rest =>
    if rest.isEmpty then none
    else
      let parsed :=
        match splitFirstChar ':' rest with
        | none => some (t!"public", rest)
        | some (head, tail) =>
          if head == t!"blake3" then some (t!"public", rest)
          else some (head, tail)
      match parsed with
      | some (domain, ref) =>
        if validTerraneDomain domain && validBaseRefFragment ref then
          some (domain, ref)
        else none
      | none => none
  | _ => none

/-- Whether `raw` is a valid `terrane:[<domain>:]<ref>` base reference. -/
def validTerraneBase (raw : Text) : Bool :=
  (parseTerraneBase raw).isSome

/-- Whether `raw` is a valid sandbox base: a `/nix/store/<name>` path or
a `terrane:[<domain>:]<ref>` reference. -/
def validBase (raw : Text) : Bool :=
  validStorePath raw || validTerraneBase raw

def Attachment.problems (attachment : Attachment) : List Problem :=
  need (validName attachment.name) (.attachmentName attachment.name) ++
  match attachment.source with
  | .host path => need (validPath path) (.attachmentPath attachment.name)
  | .export _ name =>
    need (validName name) (.attachmentExport attachment.name) ++
    need (!attachment.write) (.exportWritable attachment.name)
  | .terrane ref domain subpath _ =>
    need (validTerraneRef ref && validTerraneDomain domain && validSubpath subpath)
      (.attachmentTerrane attachment.name) ++
    need (!attachment.write) (.terraneWritable attachment.name)

def optionalEnv (env : Option Text) : Bool :=
  match env with
  | some name => validEnvName name
  | none => true

def Secret.problems (secret : Secret) : List Problem :=
  need (validName secret.name) (.secretName secret.name) ++
  need (match secret.source with
        | .file path => validPath path
        | .supplied => true) (.secretPath secret.name) ++
  need (optionalEnv secret.env) (.secretEnv secret.name)

def Socket.problems (socket : Socket) : List Problem :=
  need (validName socket.name) (.socketName socket.name) ++
  need (validPath socket.path) (.socketPath socket.name) ++
  need (optionalEnv socket.env) (.socketEnv socket.name)

def Cache.problems (cache : Cache) : List Problem :=
  need (validCachePath cache.path) (.cachePath cache.path) ++
  need (match cache.seed with
        | some seed => validPath seed
        | none => true) (.cacheSeed cache.path)

/-- Whether a list has no repeated element. -/
def distinct {α : Type} [DecidableEq α] (items : List α) : Bool :=
  decide items.Nodup

/-- The checks a spec must pass, in a fixed order; each yields the problems
it found. -/
def Spec.checks (spec : Spec) : List (List Problem) :=
  [need (spec.version == 1) .version,
  need (validName spec.name) .name,
  need (validBase spec.base) .base,
  spec.roots.flatMap (fun root => need (validStorePath root) (.root root)),
  need (decide (spec.roots.length ≤ maxRoots)) .tooManyRoots,
  need (decide (minMemory ≤ spec.limits.memory)) .memory,
  need (decide (1 ≤ spec.limits.cpu)) .cpu,
  need (decide (1 ≤ spec.limits.tasks)) .tasks,
  need (decide (spec.user < 65536 ∧ spec.group < 65536)) .user,
  need (validPath spec.workdir) .workdir,
  spec.env.flatMap (fun entry =>
    need (validEnvName entry.1 && validEnvValue entry.2) (.env entry.1)),
  need (decide (spec.env.length ≤ maxEnv)) .tooManyEnv,
  (indexed spec.network.allow).flatMap (fun entry => entry.2.problems entry.1),
  need (decide (spec.network.allow.length ≤ maxAllow)) .tooManyAllow,
  (indexed spec.network.publish).flatMap (fun entry => entry.2.problems entry.1),
  need (distinct (spec.network.publish.map fun p => (p.hostAddress, p.hostPort)))
    .duplicatePublish,
  need (decide (spec.network.publish.length ≤ maxPublish)) .tooManyPublish,
  (indexed spec.network.hostAllowlist).flatMap (fun entry =>
    need (validHostPattern entry.2) (.hostAllowlist entry.1)),
  need (decide (spec.network.hostAllowlist.length ≤ maxHostAllowlist)) .tooManyHostAllowlist,
  spec.attachments.flatMap Attachment.problems,
  need (distinct (spec.attachments.map (·.name))) .duplicateAttachment,
  need (decide (spec.attachments.length ≤ maxAttachments)) .tooManyAttachments,
  spec.secrets.flatMap Secret.problems,
  need (distinct (spec.secrets.map (·.name))) .duplicateSecret,
  need (decide (spec.secrets.length ≤ maxSecrets)) .tooManySecrets,
  spec.sockets.flatMap Socket.problems,
  need (distinct (spec.sockets.map (·.name))) .duplicateSocket,
  need (decide (spec.sockets.length ≤ maxSockets)) .tooManySockets,
  spec.caches.flatMap Cache.problems,
  need (distinct (spec.caches.map (·.path))) .duplicateCache,
  need (decide (spec.caches.length ≤ maxCaches)) .tooManyCaches]

/-- Everything wrong with a spec. A spec is valid when there is nothing. -/
def Spec.problems (spec : Spec) : List Problem :=
  spec.checks.flatten

/-- A spec the daemon accepts. -/
def Spec.Valid (spec : Spec) : Prop :=
  spec.problems = []

instance (spec : Spec) : Decidable spec.Valid :=
  inferInstanceAs (Decidable (spec.problems = []))

theorem flatMap_nil {α β : Type} {items : List α} {f : α → List β}
    (empty : items.flatMap f = []) : ∀ item ∈ items, f item = [] := by
  simpa [List.flatMap_eq_nil_iff] using empty

variable {spec : Spec}

/-- A valid spec passes each check. -/
theorem Spec.Valid.check (valid : spec.Valid) {group : List Problem} (mem : group ∈ spec.checks) :
    group = [] :=
  List.flatten_eq_nil_iff.mp valid group mem

/-- A valid spec's own name is a name, its base is a store path or
Terrane base reference, and its roots are store paths. -/
theorem valid_identity (valid : spec.Valid) :
    validName spec.name = true ∧ validBase spec.base = true ∧
      ∀ root ∈ spec.roots, validStorePath root = true := by
  have name : need (validName spec.name) .name = [] := valid.check (by simp [Spec.checks])
  have base : need (validBase spec.base) .base = [] := valid.check (by simp [Spec.checks])
  refine ⟨need_nil.mp name, need_nil.mp base, ?_⟩
  intro root mem
  have roots : spec.roots.flatMap (fun root => need (validStorePath root) (.root root)) = [] :=
    valid.check (by simp [Spec.checks])
  exact need_nil.mp (flatMap_nil roots root mem)

/-- A valid spec's attachments have distinct names that are names, host
sources that are paths, and exports that are read-only. -/
theorem valid_attachments (valid : spec.Valid) :
    (spec.attachments.map (·.name)).Nodup ∧
      ∀ attachment ∈ spec.attachments, validName attachment.name = true ∧
        (∀ path, attachment.source = .host path → validPath path = true) ∧
        (∀ exporter name, attachment.source = .export exporter name →
          validName name = true ∧ attachment.write = false) := by
  have each : spec.attachments.flatMap Attachment.problems = [] :=
    valid.check (by simp [Spec.checks])
  have unique : need (distinct (spec.attachments.map (·.name))) .duplicateAttachment = [] :=
    valid.check (by simp [Spec.checks])
  refine ⟨by simpa [distinct] using need_nil.mp unique, ?_⟩
  intro attachment mem
  have clean := flatMap_nil each attachment mem
  simp only [Attachment.problems, List.append_eq_nil_iff, need_nil] at clean
  refine ⟨clean.1, ?_, ?_⟩
  · intro path isHost
    simpa [isHost, need_nil] using clean.2
  · intro exporter name isExport
    simpa [isExport, need_nil] using clean.2

/-- Every Terrane attachment in a valid spec has a valid ref, disclosure domain,
and relative subpath, and is strictly read-only. -/
theorem valid_terrane_attachments (valid : spec.Valid) :
    ∀ attachment ∈ spec.attachments, ∀ ref domain subpath follow,
      attachment.source = .terrane ref domain subpath follow →
      validTerraneRef ref = true ∧ validTerraneDomain domain = true ∧
        validSubpath subpath = true ∧ attachment.write = false := by
  have each : spec.attachments.flatMap Attachment.problems = [] :=
    valid.check (by simp [Spec.checks])
  intro attachment mem ref domain subpath follow isTerrane
  have clean := flatMap_nil each attachment mem
  simp only [Attachment.problems, isTerrane, List.append_eq_nil_iff, need_nil, Bool.and_eq_true,
    Bool.not_eq_true'] at clean
  exact ⟨clean.2.1.1.1, clean.2.1.1.2, clean.2.1.2, clean.2.2⟩

/-- A valid spec's secrets and sockets have distinct names that are names. -/
theorem valid_secrets (valid : spec.Valid) :
    (spec.secrets.map (·.name)).Nodup ∧ (spec.sockets.map (·.name)).Nodup ∧
      (∀ secret ∈ spec.secrets, validName secret.name = true) ∧
      ∀ socket ∈ spec.sockets, validName socket.name = true ∧ validPath socket.path = true := by
  have secrets : spec.secrets.flatMap Secret.problems = [] := valid.check (by simp [Spec.checks])
  have sockets : spec.sockets.flatMap Socket.problems = [] := valid.check (by simp [Spec.checks])
  have uniqueSecrets : need (distinct (spec.secrets.map (·.name))) .duplicateSecret = [] :=
    valid.check (by simp [Spec.checks])
  have uniqueSockets : need (distinct (spec.sockets.map (·.name))) .duplicateSocket = [] :=
    valid.check (by simp [Spec.checks])
  refine ⟨by simpa [distinct] using need_nil.mp uniqueSecrets,
    by simpa [distinct] using need_nil.mp uniqueSockets, ?_, ?_⟩
  · intro secret mem
    have clean := flatMap_nil secrets secret mem
    simp only [Secret.problems, List.append_eq_nil_iff, need_nil] at clean
    exact clean.1.1
  · intro socket mem
    have clean := flatMap_nil sockets socket mem
    simp only [Socket.problems, List.append_eq_nil_iff, need_nil] at clean
    exact ⟨clean.1.1, clean.1.2⟩

/-- A valid spec publishes real ports, and no host endpoint twice. -/
theorem valid_ports (valid : spec.Valid) :
    (spec.network.publish.map fun p => (p.hostAddress, p.hostPort)).Nodup ∧
      ∀ publish ∈ spec.network.publish,
        validPort publish.hostPort = true ∧ validPort publish.sandboxPort = true := by
  have each : (indexed spec.network.publish).flatMap (fun entry => entry.2.problems entry.1) = [] :=
    valid.check (by simp [Spec.checks])
  have unique : need (distinct (spec.network.publish.map fun p => (p.hostAddress, p.hostPort)))
      .duplicatePublish = [] := valid.check (by simp [Spec.checks])
  refine ⟨by simpa [distinct] using need_nil.mp unique, ?_⟩
  intro publish mem
  obtain ⟨index, inRange, at_⟩ := List.getElem_of_mem mem
  have zipped : (index, publish) ∈ indexed spec.network.publish := by
    rw [indexed, List.mem_iff_getElem]
    exact ⟨index, by simpa using inRange, by simp [at_]⟩
  have clean := flatMap_nil each _ zipped
  simp only [Publish.problems, need_nil, Bool.and_eq_true] at clean
  exact ⟨clean.1.2, clean.2⟩

/-- A valid spec is within every fixed bound. -/
theorem valid_bounds (valid : spec.Valid) :
    spec.roots.length ≤ maxRoots ∧ spec.network.allow.length ≤ maxAllow ∧
      spec.network.publish.length ≤ maxPublish ∧ spec.attachments.length ≤ maxAttachments ∧
      spec.secrets.length ≤ maxSecrets ∧ spec.sockets.length ≤ maxSockets ∧
      spec.caches.length ≤ maxCaches ∧ spec.env.length ≤ maxEnv ∧
      minMemory ≤ spec.limits.memory := by
  have roots : need (decide (spec.roots.length ≤ maxRoots)) .tooManyRoots = [] :=
    valid.check (by simp [Spec.checks])
  have allow : need (decide (spec.network.allow.length ≤ maxAllow)) .tooManyAllow = [] :=
    valid.check (by simp [Spec.checks])
  have publish : need (decide (spec.network.publish.length ≤ maxPublish)) .tooManyPublish = [] :=
    valid.check (by simp [Spec.checks])
  have attachments :
      need (decide (spec.attachments.length ≤ maxAttachments)) .tooManyAttachments = [] :=
    valid.check (by simp [Spec.checks])
  have secrets : need (decide (spec.secrets.length ≤ maxSecrets)) .tooManySecrets = [] :=
    valid.check (by simp [Spec.checks])
  have sockets : need (decide (spec.sockets.length ≤ maxSockets)) .tooManySockets = [] :=
    valid.check (by simp [Spec.checks])
  have caches : need (decide (spec.caches.length ≤ maxCaches)) .tooManyCaches = [] :=
    valid.check (by simp [Spec.checks])
  have env : need (decide (spec.env.length ≤ maxEnv)) .tooManyEnv = [] :=
    valid.check (by simp [Spec.checks])
  have memory : need (decide (minMemory ≤ spec.limits.memory)) .memory = [] :=
    valid.check (by simp [Spec.checks])
  exact ⟨of_decide_eq_true (need_nil.mp roots), of_decide_eq_true (need_nil.mp allow),
    of_decide_eq_true (need_nil.mp publish), of_decide_eq_true (need_nil.mp attachments),
    of_decide_eq_true (need_nil.mp secrets), of_decide_eq_true (need_nil.mp sockets),
    of_decide_eq_true (need_nil.mp caches), of_decide_eq_true (need_nil.mp env),
    of_decide_eq_true (need_nil.mp memory)⟩

/-- A valid spec's caches are mounted outside the design's own mount points,
at distinct paths. -/
theorem valid_caches (valid : spec.Valid) :
    (spec.caches.map (·.path)).Nodup ∧
      ∀ cache ∈ spec.caches, validPath cache.path = true ∧
        ∀ dir ∈ reservedDirs, beneath dir cache.path = false := by
  have each : spec.caches.flatMap Cache.problems = [] := valid.check (by simp [Spec.checks])
  have unique : need (distinct (spec.caches.map (·.path))) .duplicateCache = [] :=
    valid.check (by simp [Spec.checks])
  refine ⟨by simpa [distinct] using need_nil.mp unique, ?_⟩
  intro cache mem
  have clean := flatMap_nil each cache mem
  simp only [Cache.problems, List.append_eq_nil_iff, need_nil, validCachePath, Bool.and_eq_true,
    Bool.not_eq_true', List.any_eq_false] at clean
  exact ⟨clean.1.1, fun dir inDirs => by simpa using clean.1.2 dir inDirs⟩

/-- A valid spec has version 1, positive CPU/task ceilings, in-range user and
group IDs, and a canonical working directory path. -/
theorem valid_runtime_defaults (valid : spec.Valid) :
    spec.version = 1 ∧ 1 ≤ spec.limits.cpu ∧ 1 ≤ spec.limits.tasks ∧
      spec.user < 65536 ∧ spec.group < 65536 ∧ validPath spec.workdir = true := by
  have ver : need (spec.version == 1) .version = [] := valid.check (by simp [Spec.checks])
  have cpu : need (decide (1 ≤ spec.limits.cpu)) .cpu = [] := valid.check (by simp [Spec.checks])
  have tasks : need (decide (1 ≤ spec.limits.tasks)) .tasks = [] := valid.check (by simp [Spec.checks])
  have ug : need (decide (spec.user < 65536 ∧ spec.group < 65536)) .user = [] :=
    valid.check (by simp [Spec.checks])
  have wd : need (validPath spec.workdir) .workdir = [] := valid.check (by simp [Spec.checks])
  have hug := of_decide_eq_true (need_nil.mp ug)
  exact ⟨by simpa using need_nil.mp ver, of_decide_eq_true (need_nil.mp cpu),
    of_decide_eq_true (need_nil.mp tasks), hug.1, hug.2, need_nil.mp wd⟩

/-- Every environment variable in a valid spec has a valid name and value. -/
theorem valid_env (valid : spec.Valid) :
    ∀ entry ∈ spec.env, validEnvName entry.1 = true ∧ validEnvValue entry.2 = true := by
  have each : spec.env.flatMap (fun entry =>
      need (validEnvName entry.1 && validEnvValue entry.2) (.env entry.1)) = [] :=
    valid.check (by simp [Spec.checks])
  intro entry mem
  have clean := need_nil.mp (flatMap_nil each entry mem)
  simpa [Bool.and_eq_true] using clean

/-- Every network allow entry in a valid spec has a valid CIDR (when targeting
a CIDR) and a valid port (when naming a port). -/
theorem valid_allow (valid : spec.Valid) :
    ∀ allow ∈ spec.network.allow,
      (∀ range, allow.target = .cidr range → range.valid = true) ∧
      (∀ port, allow.port = some port → validPort port = true) := by
  have each : (indexed spec.network.allow).flatMap (fun entry => entry.2.problems entry.1) = [] :=
    valid.check (by simp [Spec.checks])
  intro allow mem
  obtain ⟨index, inRange, at_⟩ := List.getElem_of_mem mem
  have zipped : (index, allow) ∈ indexed spec.network.allow := by
    rw [indexed, List.mem_iff_getElem]
    exact ⟨index, by simpa using inRange, by simp [at_]⟩
  have clean := flatMap_nil each _ zipped
  simp only [Allow.problems, List.append_eq_nil_iff, need_nil] at clean
  constructor
  · intro range isCidr
    simpa [isCidr] using clean.1
  · intro port hasPort
    simpa [hasPort] using clean.2

/-- Every file-backed secret in a valid spec names a valid host path, and every
secret, socket, and cache seed has valid optional fields. -/
theorem valid_secret_socket_cache_fields (valid : spec.Valid) :
    (∀ secret ∈ spec.secrets,
        (∀ path, secret.source = .file path → validPath path = true) ∧
        optionalEnv secret.env = true) ∧
      (∀ socket ∈ spec.sockets, optionalEnv socket.env = true) ∧
      (∀ cache ∈ spec.caches, ∀ seed, cache.seed = some seed → validPath seed = true) := by
  have secrets : spec.secrets.flatMap Secret.problems = [] := valid.check (by simp [Spec.checks])
  have sockets : spec.sockets.flatMap Socket.problems = [] := valid.check (by simp [Spec.checks])
  have caches : spec.caches.flatMap Cache.problems = [] := valid.check (by simp [Spec.checks])
  refine ⟨?_, ?_, ?_⟩
  · intro secret mem
    have clean := flatMap_nil secrets secret mem
    simp only [Secret.problems, List.append_eq_nil_iff, need_nil] at clean
    exact ⟨fun path isFile => by simpa [isFile] using clean.1.2, clean.2⟩
  · intro socket mem
    have clean := flatMap_nil sockets socket mem
    simp only [Socket.problems, List.append_eq_nil_iff, need_nil] at clean
    exact clean.2
  · intro cache mem seed hasSeed
    have clean := flatMap_nil caches cache mem
    simp only [Cache.problems, List.append_eq_nil_iff, need_nil] at clean
    simpa [hasSeed] using clean.2

end Sandbox.Spec
