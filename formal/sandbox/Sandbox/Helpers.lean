import Sandbox.Layout

/-!
# The helpers

The daemon decides; helpers act. A helper is a small root program the daemon
runs for one step. Every helper obeys the same contract:

* **Invocation.** `PROGRAM VERB --id=ID [--name=NAME] [--other=ID]`
  (`Call.argv`). Everything else it needs arrives as one JSON object on
  standard input, the *job*, described with each call below. A helper never
  reads the spec, the policy, or another sandbox's directory by itself, and
  never authorizes anything: only the daemon runs it, and the daemon has
  already decided.
* **Exit status.** 0: the step is done. 1: it failed, and the last line of
  standard error says why; the daemon reports that line as the reply's
  `message` and the call's verb as its `step`. 2: the job was malformed, a
  daemon bug.
* **Idempotence.** Running a call again after it succeeded changes nothing
  and succeeds. Running it after it was interrupted completes it. A `down`,
  `delete`, or `destroy` call succeeds when there is nothing to remove. This
  is what lets the daemon recover from any crash by rerunning calls
  (`Activation.stop_from_any`).
* **No state.** A helper keeps no file of its own. What it made is its
  record: a mount, an interface, a directory.
* **Locks.** The daemon holds the sandbox's lock around every call. A helper
  takes none, except `aos-sbx-store`, which also holds Nix's own locks through
  the Nix daemon.

The names in arguments are `Text.validName`s the daemon has checked, so each
is one path component and none is an option (`argv_options`).
-/

namespace Sandbox.Helpers

open Text

/-- A helper program. -/
inductive Program where
  | rootfs
  | tree
  | net
  | store
  | bind
  | exec
  | logs
  deriving Repr, DecidableEq

/-- The program's file name, found on the daemon's fixed `PATH`. -/
def Program.name : Program → Text
  | .rootfs => t!"aos-sbx-rootfs"
  | .tree => t!"aos-sbx-tree"
  | .net => t!"aos-sbx-net"
  | .store => t!"aos-sbx-store"
  | .bind => t!"aos-sbx-bind"
  | .exec => t!"aos-sbx-exec"
  | .logs => t!"aos-sbx-logs"

/-- One helper invocation. -/
inductive Call where
  /-- Job: `slot`, `project`, `quota`. Creates `Layout.sandboxDir` and its
  `upper`, `overlay-work`, `work`, `gcroots`, `snapshots`, `exports`, and
  `caches` directories, sets the XFS project ID with the inherit flag on the
  sandbox directory, and sets the project's block quota (hard limit =
  `quota`). -/
  | rootfsCreate (id : Nat)
  /-- Job: `project`. Deletes the sandbox directory and clears the project's
  quota. The sandbox must be down. -/
  | rootfsDestroy (id : Nat)
  /-- Job: `slot`, `uidBase`, `base`, `user`, `group`, `caches` (each `path`
  and an already opened seed, passed as a file descriptor). Mounts the root
  filesystem at `Layout.Runtime.root`: the read-only base directory `base` as
  the lower layer, `upper` and `overlay-work` as the upper and work directories,
  each layer through an ID-mapped mount that maps stored IDs 0 to 65535 onto the
  slot's host range (`Alloc.hostUid`). Then, inside that root: `work/` at
  `/work` through the same mapping, and each cache at its path, as an overlay
  of its `data` directory over its seed (options
  `index=off,metacopy=off,redirect_dir=off,nodev,nosuid`), or `data` alone
  when it has no seed. Creates the empty `store` and `mnt` staging
  directories and makes them shared mounts. -/
  | rootfsUp (id : Nat)
  /-- Unmounts everything under `Layout.runDir`, recursively and lazily, and
  removes the directory. -/
  | rootfsDown (id : Nat)
  /-- Reflink-copies `upper` and `work` to `snapshots/.NAME.tmp`, writes
  `roots.json` (the spec's roots), registers each root as an indirect GC
  root under the snapshot's own `gcroots`, and renames the directory to
  `snapshots/NAME`. Fails if `NAME` exists. The sandbox is stopped or
  frozen (`Lifecycle.copy_quiescent`). -/
  | rootfsSnapshot (id : Nat) (name : Text)
  /-- Replaces `upper` and `work` with reflink copies of the snapshot's, by
  rename, and empties every cache's `data`. The daemon then writes the
  snapshot's roots into the spec. The sandbox is stopped
  (`Lifecycle.restore_stopped`). -/
  | rootfsRestore (id : Nat) (name : Text)
  /-- Deletes `snapshots/NAME` and with it the snapshot's GC roots. -/
  | rootfsSnapshotDelete (id : Nat) (name : Text)
  /-- Job: the child's `slot`, `project`, `quota`. Does `rootfsCreate` for
  `child`, then reflink-copies the parent's `upper` and `work` into it. No
  snapshot, export, or cache is copied. Stored IDs are the sandbox's view, so
  no ownership is rewritten. -/
  | rootfsFork (id child : Nat)
  /-- Empties every cache's `data`. The sandbox is stopped. -/
  | rootfsCacheClear (id : Nat)
  /-- Job: optional `slot`, `uidBase`. Atomically swaps the read-only mount at
  `Layout.Runtime.config`/modules to the current `Layout.Item.config` directory
  using `MOVE_MOUNT_BENEATH`, propagating live config updates into a running
  sandbox's `/run/host/config/modules`. -/
  | rootfsConfigSync (id : Nat)
  /-- Reads a Terrane seed pack from standard input and unpacks it into an empty
  `work/` (`Tree`). Job: `user`, `group`. -/
  | treeSeed (id : Nat)
  /-- Job: `subpath`. Copies `work/SUBPATH` to `exports/NAME` (`Tree`). Fails
  if `NAME` exists. -/
  | treeExport (id : Nat) (name : Text)
  /-- Deletes `exports/NAME`. The daemon has checked that no spec attaches
  it. -/
  | treeExportDelete (id : Nat) (name : Text)
  /-- Job: `owner`, `slot`, `uidBase`. Mounts `exports/NAME` at
  `Layout.view`, read-only, `nosuid`, `nodev`, `noexec`, ID-mapped to the
  exporting sandbox's own range, in a directory only the owner can enter.
  Prints the path. -/
  | treeView (id : Nat) (name : Text)
  /-- Job: `address`, `gateway`, `script` (`Firewall.install`). In order:
  feeds `script` to `nft -f -`; creates the network namespace at
  `Layout.netns`; creates the interface pair `Layout.interface` and `host0`,
  moves `host0` into the namespace; gives it `address/32` and a default
  route by way of `gateway`; adds the host route `address/32` by way of the
  host end; writes `Confine.guestSysctls` in the namespace; and brings both
  ends up. The interface never exists without its chain
  (`Net.Inv.filtered`). -/
  | netUp (id : Nat)
  /-- Job: `address`, `script`. Feeds `script` to `nft -f -`, then deletes the
  connection-tracking entries whose source is `address`, so a narrowed rule
  cuts flows it no longer allows. -/
  | netRules (id : Nat)
  /-- Job: `address`, `script` (`Firewall.remove`). In order: deletes the
  interface and the namespace; deletes the connection-tracking entries for
  `address`; feeds `script` to `nft -f -`. -/
  | netDown (id : Nat)
  /-- Job: `desired`, `graph` source. Computes the closure of
  `desired` and performs `Store.procedure`: registers roots through the host
  Nix store, bind-mounts each path read-only on the staging directory in
  dependency order, unmounts referrer-first, and drops roots last. Must
  reproduce the `update` vectors. -/
  | storeSync (id : Nat)
  /-- Unmounts every path from the store staging directory. Keeps the
  roots. -/
  | storeDown (id : Nat)
  /-- Job: `owner` (user ID, group ID, supplementary groups), `user`, `group`,
  `slot`, `uidBase`, `attachments`. For each attachment, opens the source in
  a child with the owner's credentials (`O_PATH | O_DIRECTORY`, then
  `faccessat2` for read and search, and write if asked), clones the opened
  tree without recursion, sets it read-only unless writable, `nosuid`,
  `nodev`, private, and ID-mapped (a host directory: the owner's IDs to the
  spec's user and group; an export: the consumer's slot range), and then
  performs `Attach.reconcile` for every name present in the spec or the
  staging directory, using `move_mount` with `MOVE_MOUNT_BENEATH` to
  replace. Fails, naming the attachment, if the owner cannot open one. -/
  | bindSync (id : Nat)
  /-- Unmounts everything from the attachment staging directory. -/
  | bindDown (id : Nat)
  /-- Hands one request to the sandbox's PID 1 (`Init`). The request arrives
  on standard input; the client's connection is file descriptor 3. -/
  | execRun (id : Nat)
  /-- Job: `port`. Enters only the sandbox's network namespace, connects to
  `127.0.0.1:port` with a five second timeout, and sends the connected socket
  to the client on file descriptor 3. -/
  | execDial (id : Nat)
  /-- Job: `lines`, `since`, `follow`, `events`. Reads the journal namespace
  `aos-sandbox` with the fixed match `_SYSTEMD_UNIT=` `Layout.unit`, and with
  `events` also the daemon's audit records for the sandbox, and writes them to
  file descriptor 3. -/
  | logs (id : Nat)
  deriving Repr, DecidableEq

/-- The program a call runs. -/
def Call.program : Call → Program
  | .rootfsCreate _ | .rootfsDestroy _ | .rootfsUp _ | .rootfsDown _ | .rootfsSnapshot .. |
    .rootfsRestore .. | .rootfsSnapshotDelete .. | .rootfsFork .. | .rootfsCacheClear _ |
    .rootfsConfigSync _ => .rootfs
  | .treeSeed _ | .treeExport .. | .treeExportDelete .. | .treeView .. => .tree
  | .netUp _ | .netRules _ | .netDown _ => .net
  | .storeSync _ | .storeDown _ => .store
  | .bindSync _ | .bindDown _ => .bind
  | .execRun _ | .execDial _ => .exec
  | .logs _ => .logs

/-- The call's verb. -/
def Call.verb : Call → Text
  | .rootfsCreate _ => t!"create"
  | .rootfsDestroy _ => t!"destroy"
  | .rootfsUp _ | .netUp _ => t!"up"
  | .rootfsDown _ | .netDown _ | .storeDown _ | .bindDown _ => t!"down"
  | .rootfsSnapshot .. => t!"snapshot"
  | .rootfsRestore .. => t!"restore"
  | .rootfsSnapshotDelete .. => t!"snapshot-delete"
  | .rootfsFork .. => t!"fork"
  | .rootfsCacheClear _ => t!"cache-clear"
  | .rootfsConfigSync _ => t!"config-sync"
  | .treeSeed _ => t!"seed"
  | .treeExport .. => t!"export"
  | .treeExportDelete .. => t!"export-delete"
  | .treeView .. => t!"view"
  | .netRules _ => t!"rules"
  | .storeSync _ | .bindSync _ => t!"sync"
  | .execRun _ => t!"run"
  | .execDial _ => t!"dial"
  | .logs _ => t!"read"

/-- The sandbox a call acts on. -/
def Call.id : Call → Nat
  | .rootfsCreate id | .rootfsDestroy id | .rootfsUp id | .rootfsDown id | .rootfsSnapshot id _ |
    .rootfsRestore id _ | .rootfsSnapshotDelete id _ | .rootfsFork id _ | .rootfsCacheClear id |
    .rootfsConfigSync id |
    .treeSeed id | .treeExport id _ | .treeExportDelete id _ | .treeView id _ | .netUp id |
    .netRules id | .netDown id | .storeSync id | .storeDown id | .bindSync id | .bindDown id |
    .execRun id | .execDial id | .logs id => id

/-- The arguments after the sandbox's identifier. -/
def Call.extra : Call → List Text
  | .rootfsSnapshot _ name | .rootfsRestore _ name | .rootfsSnapshotDelete _ name |
    .treeExport _ name | .treeExportDelete _ name | .treeView _ name => [t!"--name=" ++ name]
  | .rootfsFork _ child => [t!"--other=" ++ decimal child]
  | _ => []

/-- The whole command line. -/
def Call.argv (call : Call) : List Text :=
  [call.program.name, call.verb, t!"--id=" ++ decimal call.id] ++ call.extra

/-- A call's command line is a program, a verb, and options: nothing in it
that came from a user can be read as anything but an option's value. -/
theorem argv_options (call : Call) :
    ∃ options, call.argv = call.program.name :: call.verb :: options ∧
      ∀ option ∈ options, option.take 2 = t!"--" := by
  refine ⟨(t!"--id=" ++ decimal call.id) :: call.extra, rfl, ?_⟩
  intro option mem
  rcases List.mem_cons.mp mem with rfl | mem
  · rfl
  · cases call <;> simp [Call.extra] at mem <;> subst mem <;> rfl

/-- Every helper program has a distinct executable name starting with
`aos-sbx-`. -/
theorem program_names_distinct :
    ([Program.rootfs, .tree, .net, .store, .bind, .exec, .logs].map Program.name).Nodup ∧
      ∀ p : Program, p.name.take 8 = t!"aos-sbx-" := by
  refine ⟨by decide, fun p => by cases p <;> rfl⟩

/-- Every helper call carries `--id=<decimal id>` as its first option. -/
theorem argv_has_id (call : Call) :
    (t!"--id=" ++ decimal call.id) ∈ call.argv := by
  simp [Call.argv]

example : (Call.rootfsSnapshot 42 t!"before").argv =
    [t!"aos-sbx-rootfs", t!"snapshot", t!"--id=42", t!"--name=before"] := by decide

end Sandbox.Helpers
