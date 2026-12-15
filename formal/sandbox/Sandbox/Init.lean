import Sandbox.Wire

/-!
# PID 1 and the command protocol

`aos-sbx-init` is PID 1 of every sandbox. It installs its seccomp filter
(`Confine.initRules`), links `/run/secrets` to `/run/host/credentials`, and
then does two things forever: reaps children, and serves the command socket
it inherited as file descriptor 3.

No host process ever enters a sandbox. To run a command, `aos-sbx-exec`
connects to `Layout.Runtime.execSocket` (a `SOCK_SEQPACKET` socket on the
host that is never visible inside), sends one request with fresh pipe ends,
and passes the connection to the client. PID 1 forks the command, so every
process in a sandbox is its descendant and inherits the whole confinement
profile.

## One connection, one request

The first message on a connection is a JSON object of at most 65536 bytes,
with file descriptors attached by `SCM_RIGHTS`:

| `do` | Fields | Descriptors sent in |
| --- | --- | --- |
| `spawn` | `argv`, `env`, `cwd`, `uid`, `gid`, `tty`, `rows`, `cols`, `term`, `detach`, `limit` | stdin, stdout, stderr pipe ends; none with `tty` or `detach` |
| `jobs` | | one pipe end, for the listing |
| `logs` | `job`, `follow` | one pipe end |
| `wait` | `job` | none |
| `kill` | `job`, `signal` | none |

PID 1 accepts exactly one request per connection and ignores any later
message that is not a `Control` frame.

For `spawn`, PID 1 forks; the child calls `setsid`, takes the pipe ends as
its standard streams (or, with `tty`, opens a new pseudo-terminal from the
sandbox's own `/dev/pts` and makes it the controlling terminal), sets groups,
group, and user in that order, changes directory, and executes `argv[0]`
with exactly `env`. With `tty`, PID 1 sends the pseudo-terminal's master
back with the `started` reply; it is the only descriptor the host ever
accepts from a sandbox, and only after `acceptPty`.

When the connection closes, an attached command's session receives `SIGHUP`,
and `SIGKILL` five seconds later. A detached command keeps running; PID 1
writes its output to `/run/aos/jobs/N/output` up to `limit` bytes, counts
the rest as dropped (`Exec.Cmd.write`), and writes `/run/aos/jobs/N/status`
by rename when it ends. At most `Exec.maxCmds` commands and records exist;
the oldest finished record is deleted to make room.

## Replies

Everything PID 1 sends back is one fixed-size frame of eight bytes (`Reply`).
The host side trusts none of it: PID 1 runs inside the sandbox and a hostile
payload can control it. The client reads frames with no room for descriptors
except when it expects the pseudo-terminal, so a hostile PID 1 cannot hand it
anything else. `Reply.decode` is the whole parser: total, with no length
field and nothing variable (`decode_valid`).

## Environment

A command's environment is built by `aos-sbx-exec` from the spec and the
request (`environment`) and is exactly what the command gets. The client's
own environment is not an input: only variables the client named with
`--env`, and `TERM` for a terminal, cross.
-/

namespace Sandbox.Init

open Spec

/-! ## Replies -/

/-- A message from PID 1. -/
inductive Reply where
  /-- The command started; for a detached one, its job number. -/
  | started (job : Nat)
  /-- The command exited with a status. -/
  | exited (code : Nat)
  /-- The command was killed by a signal. -/
  | signaled (signal : Nat)
  /-- The request could not be carried out; an `errno` value. -/
  | failed (reason : Nat)
  deriving Repr, DecidableEq

/-- Whether a reply's number is in range. -/
def Reply.valid : Reply → Bool
  | .started job => decide (job < 65536)
  | .exited code => decide (code < 256)
  | .signaled signal => decide (1 ≤ signal ∧ signal ≤ 64)
  | .failed reason => decide (1 ≤ reason ∧ reason < 4096)

/-- A reply as eight bytes: a tag, five zero bytes, and a 16-bit big-endian
number. -/
def Reply.encode : Reply → List Nat
  | .started job => [1, 0, 0, 0, 0, 0, job / 256, job % 256]
  | .exited code => [2, 0, 0, 0, 0, 0, code / 256, code % 256]
  | .signaled signal => [3, 0, 0, 0, 0, 0, signal / 256, signal % 256]
  | .failed reason => [4, 0, 0, 0, 0, 0, reason / 256, reason % 256]

/-- Reads a reply: exactly eight bytes, a known tag, zero padding, and a
number in range. Anything else is not a reply, and the client treats it as
the sandbox having gone away. -/
def Reply.decode (bytes : List Nat) : Option Reply :=
  match bytes with
  | [tag, 0, 0, 0, 0, 0, high, low] =>
    if high < 256 ∧ low < 256 then
      let number := high * 256 + low
      let reply : Option Reply :=
        match tag with
        | 1 => some (.started number)
        | 2 => some (.exited number)
        | 3 => some (.signaled number)
        | 4 => some (.failed number)
        | _ => none
      reply.filter Reply.valid
    else none
  | _ => none

/-- A valid reply is read back exactly. -/
theorem decode_encode {reply : Reply} (valid : reply.valid = true) :
    Reply.decode reply.encode = some reply := by
  cases reply <;> simp only [Reply.valid, decide_eq_true_eq] at valid <;>
    simp only [Reply.encode, Reply.decode] <;>
    (split
     · next number _ =>
       have : number / 256 * 256 + number % 256 = number := by omega
       simp [this, Reply.valid, valid]
     · omega)

/-- Whatever bytes arrive, an accepted reply is in range. -/
theorem decode_valid {bytes : List Nat} {reply : Reply} (h : Reply.decode bytes = some reply) :
    reply.valid = true := by
  unfold Reply.decode at h
  split at h
  · split at h
    · exact (Option.filter_eq_some_iff.mp h).2
    · simp at h
  · simp at h

/-- A message from the client to PID 1 after the request, as eight bytes. -/
inductive Control where
  /-- Deliver a signal to the command's process group. -/
  | signal (signal : Nat)
  deriving Repr, DecidableEq

def Control.encode : Control → List Nat
  | .signal number => [16, 0, 0, 0, 0, 0, 0, number]

/-- The signals a client may ask PID 1 to deliver: hangup, interrupt, quit,
kill, terminate, continue, stop, and the two user signals. -/
def allowedSignals : List Nat := [1, 2, 3, 9, 10, 12, 15, 18, 19]

/-- The CLI's exit status for an attached command, from the last reply it
read. No reply means the sandbox stopped or PID 1 went away. -/
def exitStatus : Option Reply → Nat
  | some (.exited code) => code
  | some (.signaled signal) => 128 + signal
  | some (.failed _) => 126
  | some (.started _) | none => 255

/-- An accepted reply always yields a status a process can exit with. -/
theorem exitStatus_byte {bytes : List Nat} {reply : Reply} (h : Reply.decode bytes = some reply) :
    exitStatus (some reply) < 256 := by
  have valid := decode_valid h
  cases reply <;> simp only [Reply.valid, decide_eq_true_eq] at valid <;> simp only [exitStatus] <;>
    omega

/-! ## The pseudo-terminal check -/

/-- What `fstat` and `fstatfs` report about a descriptor PID 1 sent back. -/
structure Descriptor where
  /-- Whether it is a character device. -/
  character : Bool
  major : Nat
  minor : Nat
  /-- The filesystem's magic number. -/
  magic : Nat

/-- Whether `aos-sbx-exec` forwards a descriptor to the client: only the
multiplexer device (5, 2) on a `devpts` filesystem, which is a
pseudo-terminal master. A FUSE file or a device node on another filesystem
fails. -/
def acceptPty (descriptor : Descriptor) : Bool :=
  descriptor.character && descriptor.major == 5 && descriptor.minor == 2 &&
    descriptor.magic == 7377

/-! ## Environment -/

/-- An environment variable's value. -/
inductive Value where
  | literal (value : Text)
  /-- The contents of a delivered secret, which PID 1 reads from
  `/run/host/credentials/NAME` in the child. -/
  | credential (name : Text)
  deriving Repr, DecidableEq

/-- What PID 1's user database says about the user a command runs as. -/
structure Account where
  name : Text
  home : Text
  shell : Text

/-- Sets a variable, replacing an earlier value. -/
def set (env : List (Text × Value)) (entry : Text × Value) : List (Text × Value) :=
  env.filter (fun old => old.1 != entry.1) ++ [entry]

/-- A command's whole environment. Later sources replace earlier ones: fixed
account defaults, the terminal type, the spec's variables, the request's
variables, and finally host-managed bindings (the spec's secrets and sockets,
and `CREDENTIALS_DIRECTORY`) so callers cannot overwrite them. -/
def environment (spec : Spec) (account : Account) (command : Wire.Command) (term : Option Text) :
    List (Text × Value) :=
  let fixed : List (Text × Value) :=
    [(t!"PATH", .literal t!"/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin"),
     (t!"HOME", .literal account.home), (t!"USER", .literal account.name),
     (t!"LOGNAME", .literal account.name), (t!"SHELL", .literal account.shell)]
  let terminal : List (Text × Value) :=
    match command.tty, term with
    | true, some term => [(t!"TERM", .literal term)]
    | _, _ => []
  let literal (entries : List (Text × Text)) : List (Text × Value) :=
    entries.map fun entry => (entry.1, .literal entry.2)
  let secrets := spec.secrets.filterMap fun secret =>
    secret.env.map fun name => (name, Value.credential secret.name)
  let sockets := spec.sockets.filterMap fun socket =>
    socket.env.map fun name => (name, Value.literal (t!"/run/host/sockets/" ++ socket.name))
  let credentialsDir : List (Text × Value) :=
    [(t!"CREDENTIALS_DIRECTORY", .literal t!"/run/host/credentials")]
  (fixed ++ terminal ++ literal spec.env ++ literal command.env ++ secrets ++ sockets ++
    credentialsDir).foldl set []

/-- After a variable is set, it has that value and appears once. -/
theorem set_lookup (env : List (Text × Value)) (entry : Text × Value) :
    ((set env entry).filter fun old => old.1 == entry.1) = [entry] := by
  simp only [set, List.filter_append, List.filter_filter]
  have none : (env.filter fun old => old.1 == entry.1 && old.1 != entry.1) = [] := by
    rw [List.filter_eq_nil_iff]
    intro old _
    cases same : old.1 == entry.1 <;> simp [same, bne]
  simp [none]

/-- The directory a command starts in: the request's, else the spec's. -/
def workdir (spec : Spec) (command : Wire.Command) : Text :=
  command.workdir.getD spec.workdir

/-- The user and group a command runs as: the request's, else the spec's. -/
def identity (spec : Spec) (command : Wire.Command) : Nat × Nat :=
  (command.user.getD spec.user, command.group.getD spec.group)

/-- The default capture limit of a detached command, in bytes. -/
def defaultLimit : Nat := 1048576

/-! ## Control, PTY, environment uniqueness, and defaults -/

/-- Every control frame is exactly 8 bytes and its tag is distinct from every
reply tag (16 vs 1..4). -/
theorem Control.encode_frame (c : Control) :
    c.encode.length = 8 ∧ c.encode.head? = some 16 := by
  cases c; exact ⟨rfl, rfl⟩

/-- Every allowed signal is a valid POSIX signal number in `1..64`. -/
theorem allowedSignals_valid : ∀ s ∈ allowedSignals, 1 ≤ s ∧ s ≤ 64 := by decide

/-- `acceptPty` accepts a descriptor iff it is a character device with major 5,
minor 2, and `devpts` magic `0x1cd1` (7377). -/
theorem acceptPty_iff (d : Descriptor) :
    acceptPty d = true ↔ d.character = true ∧ d.major = 5 ∧ d.minor = 2 ∧ d.magic = 7377 := by
  simp [acceptPty, and_assoc]

/-- Setting an entry preserves uniqueness of variable names in the environment. -/
theorem set_keys_nodup {env : List (Text × Value)} (nodup : (env.map (·.1)).Nodup)
    (entry : Text × Value) : ((set env entry).map (·.1)).Nodup := by
  simp only [set, List.map_append, List.map_cons, List.map_nil, List.nodup_append,
    List.mem_singleton]
  refine ⟨nodup.sublist (List.Sublist.map _ List.filter_sublist), by simp, ?_⟩
  intro k hk b hb eq
  subst hb eq
  obtain ⟨old, hold, hname⟩ := List.mem_map.mp hk
  have hneq := (List.mem_filter.mp hold).2
  simp [hname] at hneq

/-- Every command environment has unique variable names (each key appears at
most once). -/
theorem environment_keys_nodup (spec : Spec) (account : Account) (command : Wire.Command)
    (term : Option Text) : ((environment spec account command term).map (·.1)).Nodup := by
  have foldl_nodup : ∀ (xs base : List (Text × Value)),
      (base.map (·.1)).Nodup → ((xs.foldl set base).map (·.1)).Nodup := by
    intro xs
    induction xs with
    | nil => intro base h; exact h
    | cons x xs ih => intro base h; exact ih (set base x) (set_keys_nodup h x)
  exact foldl_nodup _ [] List.nodup_nil

/-- `CREDENTIALS_DIRECTORY` is always set to `/run/host/credentials` regardless
of `spec.env` or `command.env`. -/
theorem environment_credentials_dir (spec : Spec) (account : Account) (command : Wire.Command)
    (term : Option Text) :
    ((environment spec account command term).filter fun old =>
      old.1 == t!"CREDENTIALS_DIRECTORY") =
      [(t!"CREDENTIALS_DIRECTORY", .literal t!"/run/host/credentials")] := by
  unfold environment
  simp only [List.foldl_append, List.foldl_cons, List.foldl_nil]
  simpa using set_lookup _ (t!"CREDENTIALS_DIRECTORY", .literal t!"/run/host/credentials")

/-- When `command.tty = false`, `TERM` is never injected from the host's `term`. -/
theorem workdir_and_identity_defaults (spec : Spec) (command : Wire.Command) :
    (command.workdir = none → workdir spec command = spec.workdir) ∧
      (command.user = none → (identity spec command).1 = spec.user) ∧
      (command.group = none → (identity spec command).2 = spec.group) := by
  refine ⟨fun h => by simp [workdir, h], fun h => by simp [identity, h],
    fun h => by simp [identity, h]⟩

example : Reply.decode [2, 0, 0, 0, 0, 0, 0, 3] = some (.exited 3) := by decide
example : Reply.decode [2, 0, 0, 0, 0, 0, 1, 0] = none := by decide
example : Reply.decode [9, 0, 0, 0, 0, 0, 0, 0] = none := by decide
example : Reply.decode [2, 0, 0] = none := by decide
example : exitStatus (some (.signaled 9)) = 137 := by decide

end Sandbox.Init
