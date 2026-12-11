import Sandbox.Wire

/-!
# The command line

`aos-sandbox` is unprivileged. It parses its arguments, turns them into one
or two requests (`Wire`), and prints the reply. It holds no authority: every
check it makes, the daemon makes again.

`commands` is the whole command line: each command's words, its positional
arguments and their kinds, its flags, and the request it sends. `parse` is
the parser. Everything the CLI accepts is in the table; there is no
pass-through of an unknown flag.

## Rules

* **Commands may be abbreviated** to any prefix that names exactly one
  command at its level (`resolve`). An exact name always wins
  (`resolve_exact`), an abbreviation resolves only to a command it is a
  prefix of (`resolve_prefix`), and an ambiguous one is an error that lists
  the candidates, never a guess (`resolve_unique`). Flags are never
  abbreviated.
* **Flags are `--name` or `--name=value` or `--name value`.** There are no
  single-letter flags. A flag a command does not declare is an error, as is a
  second use of a flag not marked as repeatable (`scan_flags`).
* **`--` ends flags.** For a command that runs something (`exec`, `shell`),
  everything after its positional arguments is the command to run, verbatim,
  with or without `--`; it is never read as a flag of `aos-sandbox`.
* **Every value is checked by its kind** (`accepts`) before any request is
  sent, so a malformed name, path, rule, or size never reaches the daemon.
* A flag's name is the JSON field its value is sent in.

A sandbox is named by its name or its identifier. The CLI sends `list`,
finds the sandboxes the caller can see with that name, and uses the
identifier if there is exactly one (`pick`); with several, it asks for the
identifier.

A host path may be relative; the CLI makes it absolute against its working
directory without following links (`canonical`), and refuses `..`.

## Exit status

0 on success; 2 for a command line `parse` rejects; otherwise
`Wire.Result.exitCode`. `exec` and `shell` exit with the command's status.
-/

namespace Sandbox.Cli

open Text Addr Spec

/-! ## Values -/

/-- Splits text at the first occurrence of a separator. -/
def splitFirst (sep : Char) : Text → Option (Text × Text)
  | [] => none
  | c :: cs =>
    if c = sep then some ([], cs)
    else (splitFirst sep cs).map fun (before, after) => (c :: before, after)

/-- Reads a size in bytes: a number with an optional binary suffix `K`, `M`,
`G`, or `T`. -/
def size? (raw : Text) : Option Nat :=
  match raw.reverse with
  | 'K' :: digits => (number? digits.reverse).map (· * 1024)
  | 'M' :: digits => (number? digits.reverse).map (· * 1048576)
  | 'G' :: digits => (number? digits.reverse).map (· * 1073741824)
  | 'T' :: digits => (number? digits.reverse).map (· * 1099511627776)
  | _ => number? raw

/-- What a network rule names, as typed: a sandbox is still a name. -/
inductive RuleTarget where
  | cidr (range : Cidr)
  | internet
  | sandbox (name : Text)
  deriving Repr, DecidableEq

/-- A network rule as typed: `DEST[:PORT][/tcp|/udp]`, where `DEST` is a
range, `internet`, or `sandbox:NAME`. -/
structure RuleArg where
  target : RuleTarget
  port : Option Nat
  proto : Option Proto
  deriving Repr, DecidableEq

/-- Splits a trailing `/tcp` or `/udp` from a rule. -/
def splitProto (raw : Text) : Text × Option Proto :=
  match raw.reverse with
  | 'p' :: 'c' :: 't' :: '/' :: rest => (rest.reverse, some .tcp)
  | 'p' :: 'd' :: 'u' :: '/' :: rest => (rest.reverse, some .udp)
  | _ => (raw, none)

/-- Reads an optional `:PORT`. -/
def port? (raw : Option Text) : Option (Option Nat) :=
  match raw with
  | none => some none
  | some digits => (number? digits).filter validPort |>.map some

/-- Splits `HEAD[:TAIL]`. -/
def headTail (raw : Text) : Text × Option Text :=
  match splitFirst ':' raw with
  | some (head, tail) => (head, some tail)
  | none => (raw, none)

/-- Reads a network rule. -/
def rule? (raw : Text) : Option RuleArg :=
  let (body, proto) := splitProto raw
  let (target, tail) : Option RuleTarget × Option Text :=
    match splitFirst ':' body with
    | some (head, rest) =>
      if head = t!"sandbox" then
        let (name, tail) := headTail rest
        (if validName name then some (.sandbox name) else none, tail)
      else if head = t!"internet" then (some .internet, some rest)
      else ((Cidr.parse? head).map .cidr, some rest)
    | none =>
      if body = t!"internet" then (some .internet, none)
      else ((Cidr.parse? body).map .cidr, none)
  match target, port? tail with
  | some target, some port => some ⟨target, port, proto⟩
  | _, _ => none

/-- Reads a published port: `[HOSTADDR:]HOSTPORT:SANDBOXPORT`. The host
address defaults to 127.0.0.1. -/
def publish? (raw : Text) : Option Publish :=
  let ports (address : Nat) (host sandbox : Text) : Option Publish :=
    match (number? host).filter validPort, (number? sandbox).filter validPort with
    | some hostPort, some sandboxPort => some ⟨address, hostPort, sandboxPort⟩
    | _, _ => none
  match splitOn ':' raw with
  | [host, sandbox] => ports 2130706433 host sandbox
  | [address, host, sandbox] => (dotted? address).bind fun address => ports address host sandbox
  | _ => none

/-- A grant as typed: `user:NAME=ROLE` or `group:NAME=ROLE`. The CLI looks
the name up in the user database and sends its number. -/
structure GrantArg where
  group : Bool
  name : Text
  share : Authz.Share
  deriving Repr, DecidableEq

def grant? (raw : Text) : Option GrantArg :=
  match splitFirst '=' raw with
  | some (subject, role) =>
    let share : Option Authz.Share :=
      if role = t!"viewer" then some .viewer
      else if role = t!"operator" then some .operator
      else none
    match splitFirst ':' subject, share with
    | some (kind, name), some share =>
      if !validName name then none
      else if kind = t!"user" then some ⟨false, name, share⟩
      else if kind = t!"group" then some ⟨true, name, share⟩
      else none
    | _, _ => none
  | none => none

/-- Where the CLI takes a supplied secret's value from. -/
inductive SecretFrom where
  /-- The CLI's standard input. -/
  | stdin
  /-- A variable of the CLI's environment. -/
  | env (name : Text)
  /-- A file the CLI reads itself. -/
  | file (path : Text)
  deriving Repr, DecidableEq

/-- Reads `NAME=-`, `NAME=env:VAR`, or `NAME=file:PATH`. -/
def secret? (raw : Text) : Option (Text × SecretFrom) :=
  match splitFirst '=' raw with
  | some (name, source) =>
    if !validName name then none
    else if source = t!"-" then some (name, .stdin)
    else
      match splitFirst ':' source with
      | some (kind, value) =>
        if kind = t!"env" && validEnvName value then some (name, .env value)
        else if kind = t!"file" && !value.isEmpty then some (name, .file value)
        else none
      | none => none
  | none => none

/-- A path joined to a working directory, with empty and `.` components
dropped. -/
def absolute (cwd path : Text) : Text :=
  let joined := if path.head? = some '/' then path else cwd ++ t!"/" ++ path
  t!"/" ++ join t!"/" ((splitOn '/' joined).filter fun part => !part.isEmpty && part != t!".")

/-- Makes a path absolute against a working directory, without following
links: `.` components are dropped and `..` is refused. -/
def canonical (cwd path : Text) : Option Text :=
  if validPath (absolute cwd path) then some (absolute cwd path) else none

/-- A canonical path is a valid path. -/
theorem canonical_valid {cwd path result : Text} (h : canonical cwd path = some result) :
    validPath result = true := by
  unfold canonical at h
  split at h
  · next valid =>
    rw [Option.some.injEq] at h
    exact h ▸ valid
  · simp at h

/-- The kind of a positional argument or a flag's value. -/
inductive Kind where
  /-- A sandbox: a name or an identifier. -/
  | sandbox
  | name
  /-- A host path, absolute or relative. -/
  | path
  | storePath
  /-- A base image: `/nix/store/<name>` or `terrane:[<domain>:]<ref>`. -/
  | baseImage
  | number
  | size
  | rule
  | publish
  | grant
  | secret
  /-- `VAR=VALUE`. -/
  | assign
  /-- `SANDBOX/EXPORT`. -/
  | exportRef
  /-- `stopped`, `running`, `frozen`, or `removed`. -/
  | phase
  /-- `on` or `off`. -/
  | switch
  /-- Signal number (`1..64`) or POSIX signal name (`TERM`, `SIGKILL`, ...). -/
  | signal
  /-- A guest user or group: a name or a numeric ID. -/
  | user
  /-- Anything. -/
  | free
  deriving Repr, DecidableEq

/-- Uppercase an ASCII character list for case-insensitive signal parsing. -/
def toUpperAscii (raw : Text) : Text :=
  raw.map fun c =>
    if 'a' ≤ c && c ≤ 'z' then Char.ofNat (c.toNat - 32) else c

/-- Parses a signal number (`1..64`) or POSIX signal name (with optional `SIG` prefix). -/
def signal? (raw : Text) : Option Nat :=
  match number? raw with
  | some n => if 1 ≤ n && n ≤ 64 then some n else none
  | none =>
    let upper := toUpperAscii raw
    let stripped := match upper with
      | 'S' :: 'I' :: 'G' :: rest => rest
      | other => other
    if stripped = t!"HUP" then some 1
    else if stripped = t!"INT" then some 2
    else if stripped = t!"QUIT" then some 3
    else if stripped = t!"KILL" then some 9
    else if stripped = t!"USR1" then some 10
    else if stripped = t!"USR2" then some 12
    else if stripped = t!"TERM" then some 15
    else none

/-- Whether typed text is acceptable for a kind. -/
def accepts : Kind → Text → Bool
  | .sandbox, raw => validName raw || (number? raw).isSome
  | .name, raw => validName raw
  | .path, raw => !raw.isEmpty && !raw.contains '\x00'
  | .storePath, raw => validStorePath raw
  | .baseImage, raw => validBaseImage raw
  | .number, raw => (number? raw).isSome
  | .size, raw => (size? raw).isSome
  | .rule, raw => (rule? raw).isSome
  | .publish, raw => (publish? raw).isSome
  | .grant, raw => (grant? raw).isSome
  | .secret, raw => (secret? raw).isSome
  | .assign, raw =>
    match splitFirst '=' raw with
    | some (name, value) => validEnvName name && validEnvValue value
    | none => false
  | .exportRef, raw =>
    match splitFirst '/' raw with
    | some (sandbox, name) => (validName sandbox || (number? sandbox).isSome) && validName name
    | none => false
  | .phase, raw => [t!"stopped", t!"running", t!"frozen", t!"removed"].contains raw
  | .switch, raw => raw = t!"on" || raw = t!"off"
  | .signal, raw => (signal? raw).isSome
  | .user, raw => validName raw || (number? raw).isSome
  | .free, _ => true

/-! ## Commands -/

/-- A flag of a command. -/
structure Flag where
  /-- The name after `--`; also the JSON field its value is sent in. -/
  long : Text
  /-- The kind of its value; none for a flag that takes no value. -/
  value : Option Kind
  /-- Whether it may be given more than once. -/
  many : Bool

/-- One command. -/
structure Command where
  /-- The words that select it. -/
  words : List Text
  /-- Its required positional arguments: the JSON field each is sent in, and its
  kind. -/
  args : List (Text × Kind)
  /-- Optional trailing positional arguments accepted after `args`. -/
  optionalArgs : List (Text × Kind) := []
  /-- Whether everything after the positional arguments is a command to run
  in the sandbox. -/
  rest : Bool
  flags : List Flag
  /-- The verb of the request it sends (`Wire.Request.verb`). -/
  sends : Text

/-- Constructs a command with no optional positional arguments. -/
def cmd (words : List Text) (args : List (Text × Kind)) (rest : Bool)
    (flags : List Flag) (sends : Text) : Command :=
  { words, args, optionalArgs := [], rest, flags, sends }

/-- A flag with a value, given once. -/
def one (long : Text) (kind : Kind) : Flag := ⟨long, some kind, false⟩

/-- A flag with a value, repeatable. -/
def many (long : Text) (kind : Kind) : Flag := ⟨long, some kind, true⟩

/-- A flag without a value. -/
def switch (long : Text) : Flag := ⟨long, none, false⟩

/-- The flags that set a spec, shared by `create` and `configure`. -/
def specFlags : List Flag :=
  [one t!"image" .baseImage, many t!"root" .storePath, many t!"config" .path,
   one t!"memory" .size, one t!"cpu" .number, one t!"tasks" .number, one t!"disk" .size,
   one t!"fuse" .switch, one t!"dns" .switch, many t!"allow" .rule, many t!"publish" .publish,
   many t!"cache" .free, many t!"secret-file" .assign, many t!"secret-supplied" .name,
   many t!"socket" .assign, one t!"user" .number, one t!"group" .number, one t!"workdir" .free,
   many t!"env" .assign]

/-- The flags that say how to run a command. -/
def runFlags : List Flag :=
  [switch t!"tty", switch t!"no-tty", switch t!"no-stdin", switch t!"detach",
   one t!"output-limit" .size, one t!"stdout-limit" .size, one t!"stderr-limit" .size,
   one t!"timeout" .number, one t!"shell" .free,
   one t!"user" .user, one t!"group" .user,
   one t!"workdir" .free, many t!"env" .assign, switch t!"start"]

/-- The sandbox argument every per-sandbox command starts with. -/
def box : Text × Kind := (t!"sandbox", .sandbox)

/-- Every command. -/
def commands : List Command :=
  [cmd [t!"create"] [(t!"name", .name)] false
      (specFlags ++ [one t!"seed" .path, one t!"seed-export" .exportRef, one t!"seed-git" .path,
                     one t!"seed-terrane" .free, one t!"terrane-domain" .free,
                     one t!"spec" .path, one t!"profile" .free, many t!"share" .grant,
                     switch t!"dry-run", switch t!"json"])
      t!"create",
   cmd [t!"configure"] [box] false (specFlags ++ [switch t!"dry-run", switch t!"json"]) t!"configure",
   cmd [t!"fork"] [box, (t!"name", .name)] false
      [one t!"from-snapshot" .name, switch t!"json"] t!"fork",
   cmd [t!"start"] [box] false [many t!"secret" .secret] t!"start",
   cmd [t!"stop"] [box] false [] t!"stop",
   cmd [t!"freeze"] [box] false [] t!"freeze",
   cmd [t!"thaw"] [box] false [] t!"thaw",
   cmd [t!"hibernate"] [box] false [one t!"snapshot" .name, switch t!"json"] t!"stop",
   cmd [t!"remove"] [box] false [] t!"remove",
   cmd [t!"repair"] [box] false [switch t!"dry-run", switch t!"json"] t!"repair",
   cmd [t!"list"] [] false [switch t!"all", switch t!"json"] t!"list",
   cmd [t!"limits"] [] false [switch t!"json"] t!"limits",
   cmd [t!"status"] [box] false [switch t!"json"] t!"status",
   cmd [t!"logs"] [box] false
      [switch t!"follow", one t!"lines" .number, one t!"since" .free,
       switch t!"json", switch t!"json-lines"] t!"logs",
   cmd [t!"events"] [box] false
      [switch t!"follow", one t!"since" .free, switch t!"audit-only",
       one t!"resume-after" .free, switch t!"json", switch t!"json-lines"] t!"events",
   cmd [t!"stats"] [box] false [switch t!"json"] t!"stats",
   cmd [t!"wait"] [box] false
      [one t!"for" .phase, one t!"timeout" .number, switch t!"json"] t!"wait",
   cmd [t!"exec"] [box] true runFlags t!"exec",
   cmd [t!"shell"] [box] false
      [one t!"user" .user, one t!"group" .user, one t!"workdir" .free,
       many t!"env" .assign, switch t!"start"]
      t!"exec",
   cmd [t!"sessions"] [box] false [switch t!"json"] t!"sessions",
   cmd [t!"forward"] [box, (t!"ports", .free)] false [] t!"dial",
   cmd [t!"job", t!"list"] [box] false [switch t!"json"] t!"job",
   cmd [t!"job", t!"logs"] [box, (t!"job", .number)] false [switch t!"follow"] t!"job",
   cmd [t!"job", t!"wait"] [box, (t!"job", .number)] false [] t!"job",
   cmd [t!"job", t!"kill"] [box, (t!"job", .number)] false [one t!"signal" .signal] t!"job",
   cmd [t!"snapshot", t!"create"] [box, (t!"name", .name)] false [] t!"snapshot",
   cmd [t!"snapshot", t!"list"] [box] false [switch t!"json"] t!"snapshots",
   cmd [t!"snapshot", t!"delete"] [box, (t!"name", .name)] false [] t!"snapshot-delete",
   cmd [t!"snapshot", t!"publish"] [box, (t!"name", .name)] false
      [one t!"to" .free, one t!"domain" .free, switch t!"json"] t!"snapshot-publish",
   { words := [t!"restore"]
     args := [box]
     optionalArgs := [(t!"name", .name)]
     rest := false
     flags := [one t!"from-terrane" .free, one t!"domain" .free, switch t!"json"]
     sends := t!"restore" },
   cmd [t!"store", t!"add"] [box, (t!"add", .storePath)] false [] t!"roots",
   cmd [t!"store", t!"install"] [box, (t!"package", .free)] true [] t!"roots",
   cmd [t!"store", t!"remove"] [box, (t!"remove", .storePath)] false [] t!"roots",
   cmd [t!"store", t!"list"] [box] false [switch t!"json"] t!"status",
   cmd [t!"attach"] [box, (t!"name", .name), (t!"source", .free)] false
      [switch t!"write", switch t!"replace", switch t!"export", switch t!"noexec",
       switch t!"terrane", one t!"domain" .free, one t!"subpath" .free, switch t!"follow"]
      t!"attach",
   cmd [t!"detach"] [box, (t!"name", .name)] false [] t!"detach",
   cmd [t!"export", t!"create"] [box, (t!"name", .name)] false
      [one t!"subpath" .free, switch t!"freeze"] t!"export",
   cmd [t!"export", t!"list"] [box] false [switch t!"json"] t!"exports",
   cmd [t!"export", t!"delete"] [box, (t!"name", .name)] false [] t!"export-delete",
   cmd [t!"export", t!"path"] [box, (t!"name", .name)] false [switch t!"json"] t!"export-view",
   cmd [t!"export", t!"git-bundle"] [box, (t!"output", .path)] false
      [one t!"ref" .free] t!"exec",
   cmd [t!"export", t!"terrane"] [box, (t!"ref", .free)] false
      [one t!"subpath" .free, one t!"domain" .free, switch t!"freeze",
       one t!"message" .free, switch t!"json"] t!"export",
   cmd [t!"refresh"] [box, (t!"name", .name)] false [] t!"attach",
   cmd [t!"inspect-files"] [box] false
      [one t!"export" .name, one t!"subpath" .free, switch t!"json"] t!"export-view",
   cmd [t!"net", t!"allow"] [box, (t!"rule", .rule)] false [] t!"allow",
   cmd [t!"net", t!"deny"] [box, (t!"rule", .rule)] false [] t!"deny",
   cmd [t!"net", t!"show"] [box] false [switch t!"json"] t!"status",
   cmd [t!"share"] [box, (t!"grant", .grant)] false [one t!"as" .user] t!"share",
   cmd [t!"unshare"] [box, (t!"subject", .free)] false [] t!"share",
   cmd [t!"access"] [box] false [switch t!"json"] t!"access",
   cmd [t!"cache", t!"clear"] [box] false [] t!"cache-clear",
   cmd [t!"cache", t!"status"] [box] false [switch t!"json"] t!"status",
   cmd [t!"config", t!"sync"] [box] false
      [many t!"config" .path, switch t!"apply", switch t!"clear", switch t!"json"]
      t!"config-sync",
   cmd [t!"config", t!"status"] [box] false [switch t!"json"] t!"exec",
   cmd [t!"config", t!"list"] [box] false [switch t!"json"] t!"exec",
   cmd [t!"config", t!"add"] [box, (t!"file", .path)] false
      [one t!"name" .free, switch t!"json"] t!"exec",
   cmd [t!"config", t!"replace"] [box, (t!"name", .free), (t!"file", .path)] false
      [switch t!"json"] t!"exec",
   cmd [t!"config", t!"remove"] [box, (t!"name", .free)] false [switch t!"json"] t!"exec",
   cmd [t!"config", t!"diff"] [box] false [switch t!"json"] t!"exec",
   cmd [t!"config", t!"apply"] [box] false [switch t!"json"] t!"exec",
   cmd [t!"config", t!"rollback"] [box] false
      [one t!"generation" .number, switch t!"json"] t!"exec",
   cmd [t!"config", t!"discard"] [box] false [switch t!"json"] t!"exec"]

/-- Every command sends a request the daemon knows. -/
theorem commands_send_known : ∀ command ∈ commands, command.sends ∈ Wire.verbs := by decide

/-- No two commands have the same words. -/
theorem commands_distinct : (commands.map (·.words)).Nodup := by decide

/-! ## Choosing a command -/

/-- A reason a command line is rejected. The CLI prints it and exits 2. -/
inductive Error where
  | noCommand
  | unknownCommand (word : Text)
  | ambiguous (word : Text) (candidates : List Text)
  | unknownFlag (token : Text)
  | missingValue (flag : Text)
  | unexpectedValue (flag : Text)
  | repeated (flag : Text)
  | badValue (field : Text) (raw : Text)
  | missingArgument (field : Text)
  | extraArgument (raw : Text)
  deriving Repr, DecidableEq

/-- An error's name and the text it is about, for the CLI's message. -/
def Error.code : Error → Text × List Text
  | .noCommand => (t!"noCommand", [])
  | .unknownCommand word => (t!"unknownCommand", [word])
  | .ambiguous word candidates => (t!"ambiguous", word :: candidates)
  | .unknownFlag token => (t!"unknownFlag", [token])
  | .missingValue flag => (t!"missingValue", [flag])
  | .unexpectedValue flag => (t!"unexpectedValue", [flag])
  | .repeated flag => (t!"repeated", [flag])
  | .badValue field raw => (t!"badValue", [field, raw])
  | .missingArgument field => (t!"missingArgument", [field])
  | .extraArgument raw => (t!"extraArgument", [raw])

/-- The word a typed word stands for among `words`: itself if it is one of
them, else the only one it is a prefix of. -/
def resolve (words : List Text) (word : Text) : Except Error Text :=
  if words.contains word then .ok word
  else
    match (words.filter fun candidate => word.isPrefixOf candidate).eraseDups with
    | [] => .error (.unknownCommand word)
    | [only] => .ok only
    | several => .error (.ambiguous word several)

theorem isPrefixOf_self (word : Text) : word.isPrefixOf word = true := by
  induction word with
  | nil => rfl
  | cons c cs ih => simp [List.isPrefixOf, ih]

/-- An exact word always resolves to itself. -/
theorem resolve_exact {words : List Text} {word : Text} (mem : word ∈ words) :
    resolve words word = .ok word := by
  simp [resolve, mem]

/-- A word resolves only to a command it is a prefix of. -/
theorem resolve_prefix {words : List Text} {word found : Text}
    (h : resolve words word = .ok found) : found ∈ words ∧ word.isPrefixOf found = true := by
  unfold resolve at h
  split at h
  · next exact =>
    simp only [Except.ok.injEq] at h
    subst h
    exact ⟨by simpa using exact, isPrefixOf_self _⟩
  · split at h
    · simp at h
    · next only eq =>
      simp only [Except.ok.injEq] at h
      subst h
      have mem : only ∈ (words.filter fun candidate => word.isPrefixOf candidate).eraseDups := by
        rw [eq]
        exact List.mem_singleton_self _
      have := List.mem_filter.mp (List.mem_eraseDups.mp mem)
      exact ⟨this.1, this.2⟩
    · simp at h

/-- An abbreviation resolves only when it is unambiguous: every command it is
a prefix of is the one found. -/
theorem resolve_unique {words : List Text} {word found : Text}
    (h : resolve words word = .ok found) (abbreviated : word ∉ words) :
    ∀ other ∈ words, word.isPrefixOf other = true → other = found := by
  unfold resolve at h
  split at h
  · next exact => exact absurd (by simpa using exact) abbreviated
  · split at h
    · simp at h
    · next only eq =>
      simp only [Except.ok.injEq] at h
      subst h
      intro other mem isPrefix
      have inList : other ∈ (words.filter fun candidate => word.isPrefixOf candidate).eraseDups :=
        List.mem_eraseDups.mpr (List.mem_filter.mpr ⟨mem, isPrefix⟩)
      rw [eq] at inList
      exact List.mem_singleton.mp inList
    · simp at h

/-- Chooses the command the leading words name, and returns the remaining
tokens. A command has one word or two. -/
def choose (tokens : List Text) : Except Error (Command × List Text) :=
  match tokens with
  | [] => .error .noCommand
  | first :: rest => do
    let word ← resolve (commands.filterMap (·.words.head?)) first
    let group := commands.filter fun command => command.words.head? = some word
    match group.find? fun command => command.words.length = 1 with
    | some command => pure (command, rest)
    | none =>
      match rest with
      | [] => .error .noCommand
      | second :: rest => do
        let sub ← resolve (group.filterMap fun command => command.words[1]?) second
        match group.find? fun command => command.words = [word, sub] with
        | some command => pure (command, rest)
        | none => .error (.unknownCommand second)

/-! ## Flags and arguments -/

/-- Splits a `--name` or `--name=value` token. -/
def flagToken (token : Text) : Option (Text × Option Text) :=
  match token with
  | '-' :: '-' :: body =>
    if body.isEmpty then none
    else
      match splitFirst '=' body with
      | some (name, value) => some (name, some value)
      | none => some (body, none)
  | _ => none

/-- What scanning has collected. -/
structure Scan where
  /-- Positional arguments, in order. -/
  args : List Text
  /-- Flags, in order, each with its value if it takes one. -/
  flags : List (Text × Option Text)
  /-- The command to run in the sandbox. -/
  rest : List Text
  deriving Repr, DecidableEq

/-- Records one use of a flag, after checking its value. -/
def addFlag (flag : Flag) (value : Option Text) (acc : Scan) : Except Error Scan :=
  if !flag.many && acc.flags.any (fun used => used.1 = flag.long) then
    .error (.repeated flag.long)
  else
    match flag.value, value with
    | none, none => .ok { acc with flags := acc.flags ++ [(flag.long, none)] }
    | none, some _ => .error (.unexpectedValue flag.long)
    | some _, none => .error (.missingValue flag.long)
    | some kind, some raw =>
      if accepts kind raw then .ok { acc with flags := acc.flags ++ [(flag.long, some raw)] }
      else .error (.badValue flag.long raw)

/-- Scans the tokens after the command's words. `pending` is a flag whose
value is the next token. -/
def scan (command : Command) : List Text → Option Flag → Scan → Except Error Scan
  | [], none, acc => .ok acc
  | [], some flag, _ => .error (.missingValue flag.long)
  | token :: rest, some flag, acc =>
    match addFlag flag (some token) acc with
    | .error error => .error error
    | .ok acc => scan command rest none acc
  | token :: rest, none, acc =>
    if command.rest && acc.args.length = command.args.length then
      -- Everything from here is the command to run, verbatim.
      .ok { acc with rest := if token = t!"--" then rest else token :: rest }
    else if token = t!"--" then
      -- No flags after this: the rest are arguments, then the command to run.
      let missing := command.args.length - acc.args.length
      if command.rest then
        .ok { acc with args := acc.args ++ rest.take missing, rest := rest.drop missing }
      else .ok { acc with args := acc.args ++ rest }
    else
      match flagToken token with
      | some (name, inline) =>
        match command.flags.find? fun flag => flag.long = name with
        | none => .error (.unknownFlag token)
        | some flag =>
          if flag.value.isSome && inline.isNone then scan command rest (some flag) acc
          else
            match addFlag flag inline acc with
            | .error error => .error error
            | .ok acc => scan command rest none acc
      | none =>
        if token.head? = some '-' && token != t!"-" then .error (.unknownFlag token)
        else scan command rest none { acc with args := acc.args ++ [token] }

/-- Checks optional trailing positional arguments in order. -/
def checkOptArgs : List (Text × Kind) → List Text → Except Error Unit
  | _, [] => .ok ()
  | [], extra :: _ => .error (.extraArgument extra)
  | (field, kind) :: fields, raw :: texts =>
    if accepts kind raw then checkOptArgs fields texts else .error (.badValue field raw)

/-- Checks required positional arguments, then any optional trailing arguments. -/
def checkArgs : List (Text × Kind) → List (Text × Kind) → List Text → Except Error Unit
  | [], opt, texts => checkOptArgs opt texts
  | (field, _) :: _, _, [] => .error (.missingArgument field)
  | (field, kind) :: fields, opt, raw :: texts =>
    if accepts kind raw then checkArgs fields opt texts else .error (.badValue field raw)

/-- A parsed command line. -/
structure Invocation where
  command : Command
  args : List Text
  flags : List (Text × Option Text)
  rest : List Text

/-- Parses a command line, without the program name. -/
def parse (tokens : List Text) : Except Error Invocation :=
  match choose tokens with
  | .error error => .error error
  | .ok (command, rest) =>
    match scan command rest none ⟨[], [], []⟩ with
    | .error error => .error error
    | .ok scanned =>
      match checkArgs command.args command.optionalArgs scanned.args with
      | .error error => .error error
      | .ok _ => .ok ⟨command, scanned.args, scanned.flags, scanned.rest⟩

/-- Every flag in `flags` is one the command declares, with a value exactly
when it takes one, and that value is acceptable for its kind. -/
def Declared (command : Command) (flags : List (Text × Option Text)) : Prop :=
  ∀ used ∈ flags, ∃ flag ∈ command.flags, flag.long = used.1 ∧
    match flag.value, used.2 with
    | none, none => True
    | some kind, some raw => accepts kind raw = true
    | _, _ => False

theorem addFlag_declared {command : Command} {flag : Flag} {value : Option Text} {acc out : Scan}
    (mem : flag ∈ command.flags) (declared : Declared command acc.flags)
    (h : addFlag flag value acc = .ok out) : Declared command out.flags := by
  unfold addFlag at h
  split at h
  · simp at h
  · cases takes : flag.value with
    | none =>
      cases value with
      | some _ => simp [takes] at h
      | none =>
        simp only [takes, Except.ok.injEq] at h
        subst h
        intro used inFlags
        rcases List.mem_append.mp inFlags with old | new
        · exact declared used old
        · rw [List.mem_singleton] at new
          subst new
          exact ⟨flag, mem, rfl, by simp [takes]⟩
    | some kind =>
      cases value with
      | none => simp [takes] at h
      | some raw =>
        simp only [takes] at h
        split at h
        · next accepted =>
          simp only [Except.ok.injEq] at h
          subst h
          intro used inFlags
          rcases List.mem_append.mp inFlags with old | new
          · exact declared used old
          · rw [List.mem_singleton] at new
            subst new
            exact ⟨flag, mem, rfl, by simpa [takes] using accepted⟩
        · simp at h

/-- Scanning records only declared flags with acceptable values: an unknown
flag is an error, never passed through. -/
theorem scan_flags {command : Command} :
    ∀ (tokens : List Text) (pending : Option Flag) (acc out : Scan),
      (∀ flag, pending = some flag → flag ∈ command.flags) → Declared command acc.flags →
      scan command tokens pending acc = .ok out → Declared command out.flags := by
  intro tokens
  induction tokens with
  | nil =>
    intro pending acc out _ declared h
    cases pending with
    | none =>
      simp only [scan, Except.ok.injEq] at h
      exact h ▸ declared
    | some flag => simp [scan] at h
  | cons token rest ih =>
    intro pending acc out known declared h
    cases pending with
    | some flag =>
      simp only [scan] at h
      cases added : addFlag flag (some token) acc with
      | error error => simp [added] at h
      | ok acc' =>
        simp only [added] at h
        exact ih none acc' out (by simp) (addFlag_declared (known flag rfl) declared added) h
    | none =>
      simp only [scan] at h
      split at h
      · simp only [Except.ok.injEq] at h
        exact h ▸ declared
      · split at h
        · split at h <;> simp only [Except.ok.injEq] at h <;> exact h ▸ declared
        · split at h
          · split at h
            · simp at h
            · next flag found =>
              have mem := List.mem_of_find?_eq_some found
              split at h
              · exact ih (some flag) acc out (fun other eq => by cases eq; exact mem) declared h
              · next inline _ _ _ =>
                cases added : addFlag flag inline acc with
                | error error => simp [added] at h
                | ok acc' =>
                  simp only [added] at h
                  exact ih none acc' out (by simp) (addFlag_declared mem declared added) h
          · split at h
            · simp at h
            · exact ih none { acc with args := acc.args ++ [token] } out (by simp) declared h

/-- A parsed command line uses only flags its command declares, each with an
acceptable value. -/
theorem parse_declared {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) : Declared invocation.command invocation.flags := by
  unfold parse at h
  split at h
  · simp at h
  · next command rest _ =>
    split at h
    · simp at h
    · next scanned ran =>
      split at h
      · simp at h
      · simp only [Except.ok.injEq] at h
        subst h
        exact scan_flags rest none _ scanned (by simp) (by simp [Declared]) ran

/-! ## Naming a sandbox -/

/-- Picks the sandbox a typed name or identifier means, from the sandboxes
`list` returned (identifier and name of each one the caller can see).
Several sandboxes of different owners may share a name; then only an
identifier will do. -/
def pick (visible : List (Nat × Text)) (typed : Text) : Except Error Nat :=
  match (visible.filter fun entry => entry.2 = typed).map (·.1) with
  | [id] => .ok id
  | [] =>
    match number? typed with
    | some id => .ok id
    | none => .error (.unknownCommand typed)
  | several => .error (.ambiguous typed (several.map decimal))

/-! ## Positional argument, disambiguation, and value-parser theorems -/

/-- `checkOptArgs` succeeds only when the trailing arguments fit within `opt`
and each is accepted by its declared kind. -/
theorem checkOptArgs_spec :
    ∀ {opt : List (Text × Kind)} {raws : List Text},
      checkOptArgs opt raws = .ok () →
        raws.length ≤ opt.length ∧
          ∀ i (hi : i < opt.length) (hr : i < raws.length),
            accepts (opt[i]).2 (raws[i]) = true
  | _, [], _ => ⟨Nat.zero_le _, fun _ _ hr => by simp at hr⟩
  | [], _ :: _, h => by simp [checkOptArgs] at h
  | (_, kind) :: opt, raw :: raws, h => by
    simp only [checkOptArgs] at h
    split at h
    · next okHead =>
      obtain ⟨hlen, hrest⟩ := checkOptArgs_spec h
      refine ⟨Nat.succ_le_succ hlen, fun i hi hr => ?_⟩
      cases i with
      | zero => exact okHead
      | succ i => exact hrest i (Nat.lt_of_succ_lt_succ hi) (Nat.lt_of_succ_lt_succ hr)
    · simp at h

/-- `checkArgs` succeeds only when the positional arguments satisfy the required
and optional count bounds and every argument is accepted by its declared kind. -/
theorem checkArgs_spec :
    ∀ {req opt : List (Text × Kind)} {raws : List Text},
      checkArgs req opt raws = .ok () →
        req.length ≤ raws.length ∧ raws.length ≤ (req ++ opt).length ∧
          ∀ i (hi : i < (req ++ opt).length) (hr : i < raws.length),
            accepts ((req ++ opt)[i]).2 (raws[i]) = true
  | [], opt, raws, h => by
    obtain ⟨hlen, hrest⟩ := checkOptArgs_spec h
    simpa using ⟨hlen, hrest⟩
  | (_, _) :: _, _, [], h => by simp [checkArgs] at h
  | (_, kind) :: req, opt, raw :: raws, h => by
    simp only [checkArgs] at h
    split at h
    · next okHead =>
      obtain ⟨hmin, hmax, hrest⟩ := checkArgs_spec h
      refine ⟨Nat.succ_le_succ hmin, by simpa using Nat.succ_le_succ hmax, fun i hi hr => ?_⟩
      cases i with
      | zero => exact okHead
      | succ i =>
        exact hrest i (by simpa using Nat.lt_of_succ_lt_succ hi) (Nat.lt_of_succ_lt_succ hr)
    · simp at h

/-- A parsed command line has positional arguments within its required and
optional bounds, each accepted by its kind. -/
theorem parse_args {tokens : List Text} {invocation : Invocation}
    (h : parse tokens = .ok invocation) :
    invocation.command.args.length ≤ invocation.args.length ∧
      invocation.args.length ≤ (invocation.command.args ++ invocation.command.optionalArgs).length ∧
      ∀ i (hi : i < (invocation.command.args ++ invocation.command.optionalArgs).length)
          (hr : i < invocation.args.length),
        accepts ((invocation.command.args ++ invocation.command.optionalArgs)[i]).2
          (invocation.args[i]) = true := by
  unfold parse at h
  cases hch : choose tokens with
  | error e => simp [hch] at h
  | ok pair =>
    obtain ⟨command, rest⟩ := pair
    simp only [hch] at h
    cases hsc : scan command rest none ⟨[], [], []⟩ with
    | error e => simp [hsc] at h
    | ok scanned =>
      simp only [hsc] at h
      cases hc : checkArgs command.args command.optionalArgs scanned.args with
      | error e => simp [hc] at h
      | ok u =>
        simp only [hc, Except.ok.injEq] at h
        subst h
        exact checkArgs_spec hc

/-- If `pick` resolves `typed` to `id`, then either `(id, typed)` is the unique
matching entry in `visible` or no entry matches `typed` and `typed` parses as
the numeric identifier `id`. -/
theorem pick_spec {visible : List (Nat × Text)} {typed : Text} {id : Nat}
    (h : pick visible typed = .ok id) :
    ((id, typed) ∈ visible ∧ (visible.filter fun e => e.2 = typed).map (·.1) = [id]) ∨
      ((visible.filter fun e => e.2 = typed) = [] ∧ number? typed = some id) := by
  unfold pick at h
  cases hm : (visible.filter fun entry => entry.2 = typed).map (·.1) with
  | nil =>
    simp only [hm] at h
    cases hn : number? typed with
    | none => simp [hn] at h
    | some n =>
      simp only [hn, Except.ok.injEq] at h
      subst h
      exact .inr ⟨List.map_eq_nil_iff.mp hm, rfl⟩
  | cons a rest =>
    cases rest with
    | nil =>
      simp only [hm, Except.ok.injEq] at h
      subst h
      have memMap : a ∈ (visible.filter fun entry => entry.2 = typed).map (·.1) := by simp [hm]
      obtain ⟨e, he, heid⟩ := List.mem_map.mp memMap
      obtain ⟨hvis, hname⟩ := List.mem_filter.mp he
      have eqPair : e = (a, typed) := by
        cases e
        simp only at heid hname
        simp [heid, of_decide_eq_true hname]
      exact .inl ⟨eqPair ▸ hvis, rfl⟩
    | cons _ _ => simp [hm] at h

example : size? t!"512M" = some 536870912 := by decide
example : rule? t!"internet:443/tcp" = some ⟨.internet, some 443, some .tcp⟩ := by decide
example : rule? t!"198.51.100.0/24:5432/tcp" =
    some ⟨.cidr ⟨3325256704, 24⟩, some 5432, some .tcp⟩ := by decide
example : rule? t!"sandbox:db:5432" = some ⟨.sandbox t!"db", some 5432, none⟩ := by decide
example : rule? t!"sandbox:db" = some ⟨.sandbox t!"db", none, none⟩ := by decide
example : rule? t!"10.0.0.0/8" = some ⟨.cidr ⟨167772160, 8⟩, none, none⟩ := by decide
example : rule? t!"example.com:443" = none := by decide
example : rule? t!"internet:0" = none := by decide
example : publish? t!"8080:80" = some ⟨2130706433, 8080, 80⟩ := by decide
example : publish? t!"0.0.0.0:443:8443" = some ⟨0, 443, 8443⟩ := by decide
example : grant? t!"group:dev=operator" = some ⟨true, t!"dev", .operator⟩ := by decide
example : secret? t!"token=env:API_TOKEN" = some (t!"token", .env t!"API_TOKEN") := by decide
example : canonical t!"/home/u" t!"src/./proj" = some t!"/home/u/src/proj" := by decide
example : canonical t!"/home/u" t!"../etc" = none := by decide

end Sandbox.Cli
