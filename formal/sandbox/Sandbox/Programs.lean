/-!
# The programs

The AOS local sandbox runtime comprises twelve programs. This module is the
table of them (`programs`): for each, its role, who it runs as, which modules
of this model specify it, which `sandbox-model` commands it must reproduce,
and what architectural capabilities it is scoped out of.

The split follows what each program is trusted with:

* The CLI (`aos-sandbox`) runs unprivileged as the calling user; it holds no
  root privilege, writes no host state or firewall rules, and talks only to
  `aos-sandboxd` over the daemon socket (`cli_unprivileged`).
* The daemon (`aos-sandboxd`) decides authorization, admission, nesting
  attenuation, lifecycle transitions, and audit records, and invokes helpers.
  It is the only program scoped to write the audit journal (`one_audit_writer`).
* Single-purpose host helpers run as root under `aos-sandboxd` invocation and
  are scoped by role (note: root helpers are not separated by a kernel MAC
  single-mounter boundary, so helper isolation is architectural rather than a
  single-mounter kernel invariant):
  - `aos-sbx-net` writes the `inet aos_sbx` nftables table (`one_nftables_writer`),
    manages per-sandbox network namespaces and veth links, and drops non-`sbx*`
    traffic to the `SO_MARK`-authenticated `aos-net-proxy` port.
  - `aos-sbx-store` computes store closures, registers GC roots, and manages
    per-sandbox `/nix/store` staging mounts.
  - `aos-sbx-bind` opens host/export/Terrane attachments and manages `/mnt`
    staging mounts via `MOVE_MOUNT_BENEATH`.
  - `aos-sbx-rootfs` owns persistent sandbox directories, XFS project quotas,
    overlay rootfs mounts, snapshots, forks, and private cache layers.
  - `aos-sbx-tree` unpacks untrusted workspace seeds and sanitizes exports
    with no network or secret access.
  - `aos-sbx-exec` relays command requests and PTY descriptors to PID 1 with
    no nftables, store, or secret access.
  - `aos-sbx-logs` reads console and audit journals read-only with no
    mutating host capability (`logs_read_only`).
* `aos-sbx-init` runs as PID 1 inside the sandbox's private user namespace and
  seccomp filter (either launching guest `systemd` or directly in
  `InitMode.ephemeral`), holding zero host capabilities (`init_confined`).
* `aos-net-proxy` runs unprivileged as system user `aos-net-proxy` and is the
  shared host network egress trust boundary (`netProxy_unprivileged_network_only`),
  authenticating sandboxes via kernel `SO_MARK` or UDS `SO_PEERCRED` /
  `SO_PEERPIDFD`.
* `aos-build-broker` runs as the per-sandbox attenuated Nix worker and REAPI v2
  execution broker (`buildBroker_no_external_network`): it enforces immutable
  `BuildScope` and disclosure taint, opens zero external network sockets
  directly (delegating live fetches to `aos-net-proxy`), spawns ephemeral
  workers through `aos-sandboxd`, and promotes verified outputs under `openat2`.

Module and command names are strings, so the model cannot compare them directly
with the filesystem. Two things keep the table complete. Inside the model,
every command is assigned to a program and no name is listed twice. Outside it,
the `sandbox-model programs` command prints the table, with `modules` the
sorted `allModules` and `commands` the sorted `allCommands`; `tests/formal`
compares the first with `find Sandbox -name '*.lean'` and the second with
`ls vectors`, and fails on any difference.

Theorems:

* `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  program or command is listed twice.
* `vectors_known`, `vectors_distinct`: every program lists only known commands,
  each once.
* `shared_apart`, `modules_distinct`: shared modules are never duplicated into
  a program's list, and a program lists each module once.
* `every_command_covered`: every model command is reproduced by at least one
  program.
* `every_program_specified`: every program names at least one module and at
  least one vector command.
* `one_audit_writer`, `one_nftables_writer`, `one_secret_reader`: role-scoped
  writer isolation for audit, nftables, and host secret reads.
* `cli_unprivileged`, `init_confined`, `logs_read_only`,
  `netProxy_unprivileged_network_only`, `buildBroker_no_external_network`:
  least-privilege boundaries on untrusted, unprivileged, and broker programs.
-/

namespace Sandbox.Programs

/-- Who a program runs as. -/
inductive Identity where
  /-- The calling host user. -/
  | caller
  /-- Host root (either `aos-sandboxd` or a single-purpose root helper it spawns). -/
  | root
  /-- An unprivileged system user. -/
  | system (user : String)
  /-- Inside the sandbox's unprivileged user namespace and seccomp profile. -/
  | payload
  deriving DecidableEq, Repr

/-- A host capability a program can be kept from holding. -/
inductive Capability where
  /-- Host root privilege. -/
  | hostRoot
  /-- Writing the `inet aos_sbx` nftables table and network namespaces. -/
  | nftablesWrite
  /-- Mounting or unmounting per-sandbox `/nix/store` staging paths and GC roots. -/
  | storeMount
  /-- Mounting or unmounting per-sandbox `/mnt` attachment staging paths. -/
  | bindMount
  /-- Writing persistent sandbox rootfs, quotas, snapshots, or caches. -/
  | rootfsWrite
  /-- Reading host secret files on an owner's behalf. -/
  | secretRead
  /-- Appending records to the `aos-audit` journal namespace. -/
  | auditWrite
  /-- Creating, freezing, or stopping systemd sandbox units. -/
  | unitControl
  /-- Speaking directly to the host Nix daemon socket. -/
  | nixDaemon
  /-- Opening outbound network connections. -/
  | network
  deriving DecidableEq, Repr

/-- One concrete executable of the sandbox runtime. -/
structure Program where
  /-- Executable name. -/
  name : String
  /-- Summary of its role. -/
  role : String
  /-- Who it runs as. -/
  identity : Identity
  /-- Model modules specifying this program. -/
  modules : List String
  /-- `sandbox-model` commands whose vectors this program must reproduce. -/
  vectors : List String
  /-- Host capabilities this program must never hold. -/
  denied : List Capability
  deriving DecidableEq, Repr

/-- Every model command that runtime implementations must reproduce, named
after its directory under `vectors/`. -/
def modelCommands : List String :=
  ["activation", "admit", "attach", "audit", "caches", "cli", "commands", "confine", "disclosure",
   "environment", "exports", "firewall", "frame", "ids", "layers", "layout", "net-proxy",
   "nesting", "netsteps", "network", "ports", "procedure", "quota", "reply", "report", "request",
   "requests", "secrets", "spec", "tree", "unit", "update", "values"]

/-- The command that prints this table; checked by `tests/formal`, not a
runtime program behavior. -/
def tableCommand : String := "programs"

/-- Every command of `sandbox-model`. `tests/formal` compares this, sorted,
with the directories under `vectors/`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- Modules shared by every program: transition closure, text/address codecs,
and this program table. -/
def shared : List String :=
  ["Sandbox.Relation", "Sandbox.Text", "Sandbox.Addr", "Sandbox.Programs"]

/-- The user-facing CLI. -/
def cli : Program where
  name := "aos-sandbox"
  role := "Command line client: parses arguments, sends framed requests to aos-sandboxd, " ++
    "streams seeds and exec stdio/PTY, and maps replies to exit codes."
  identity := .caller
  modules := ["Sandbox.Cli", "Sandbox.Wire", "Sandbox.Init"]
  vectors := ["cli", "values", "frame", "request", "reply"]
  denied :=
    [.hostRoot, .nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite,
     .unitControl, .nixDaemon]

/-- The privileged control daemon. -/
def daemon : Program where
  name := "aos-sandboxd"
  role := "Socket-activated daemon: authenticates peers via SO_PEERCRED, checks specs and " ++
    "host policy, allocates slots/quotas/IDs, audits requests, manages units, and invokes helpers."
  identity := .root
  modules :=
    ["Sandbox.Daemon", "Sandbox.Wire", "Sandbox.Authz", "Sandbox.Lifecycle", "Sandbox.System",
     "Sandbox.Ids", "Sandbox.Spec", "Sandbox.HostPolicy", "Sandbox.Unit", "Sandbox.Activation",
     "Sandbox.Secrets", "Sandbox.Observe", "Sandbox.Report", "Sandbox.Limits", "Sandbox.Policy",
     "Sandbox.Disclosure", "Sandbox.Alloc", "Sandbox.Layout", "Sandbox.Helpers", "Sandbox.Confine",
     "Sandbox.Nesting"]
  vectors :=
    ["procedure", "requests", "request", "spec", "admit", "unit", "audit", "frame", "activation",
     "ports", "quota", "ids", "secrets", "disclosure", "report", "layout", "confine", "nesting"]
  denied := [.nftablesWrite, .storeMount, .bindMount, .rootfsWrite]

/-- PID 1 inside each sandbox. -/
def init : Program where
  name := "aos-sbx-init"
  role := "PID 1 inside each sandbox: installs the seccomp filter, reaps children, runs " ++
    "attached and detached commands, captures bounded output, and sends 8-byte replies."
  identity := .payload
  modules := ["Sandbox.Init", "Sandbox.Confine", "Sandbox.Exec"]
  vectors := ["reply", "commands", "confine"]
  denied :=
    [.hostRoot, .nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite,
     .unitControl, .nixDaemon, .network]

/-- The rootfs, snapshot, fork, quota, and cache-layer helper. -/
def rootfs : Program where
  name := "aos-sbx-rootfs"
  role := "Manages sandbox persistent directories, XFS project quotas, ID-mapped overlay " ++
    "root filesystems, snapshots, forks, and private cache layers."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Layout", "Sandbox.Layers", "Sandbox.Caches", "Sandbox.Alloc"]
  vectors := ["layout", "layers", "caches"]
  denied := [.nftablesWrite, .storeMount, .bindMount, .secretRead, .auditWrite, .unitControl, .nixDaemon, .network]

/-- The seed unpack and export sanitization helper. -/
def tree : Program where
  name := "aos-sbx-tree"
  role := "Unpacks client workspace Terrane seed packs into work/ and creates sanitized immutable " ++
    "exports and read-only no-exec host views."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Tree", "Sandbox.Exports", "Sandbox.Layout"]
  vectors := ["tree", "exports", "layout"]
  denied := [.nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl, .nixDaemon, .network]

/-- The network namespace and nftables helper. -/
def net : Program where
  name := "aos-sbx-net"
  role := "Sole writer of inet aos_sbx nftables table: configures per-sandbox network " ++
    "namespaces, veth interfaces, conntrack cleanup, and guest sysctls."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Firewall", "Sandbox.Net", "Sandbox.Confine", "Sandbox.Layout"]
  vectors := ["firewall", "network", "netsteps", "layout", "confine"]
  denied := [.storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl, .nixDaemon]

/-- The store closure planner, GC-root, and staging mount helper. -/
def store : Program where
  name := "aos-sbx-store"
  role := "Computes store closures, registers/drops per-sandbox indirect GC roots, and " ++
    "reconciles dependency-ordered read-only /nix/store staging mounts."
  identity := .root
  modules :=
    ["Sandbox.Helpers", "Sandbox.Store.Closure", "Sandbox.Store.Reconcile", "Sandbox.Store.Update",
     "Sandbox.Layout"]
  vectors := ["update", "layout"]
  denied := [.nftablesWrite, .bindMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl, .network]

/-- The attachment mount helper. -/
def bind : Program where
  name := "aos-sbx-bind"
  role := "Opens host directories and exports under owner credentials and reconciles /mnt " ++
    "staging mounts using MOVE_MOUNT_BENEATH."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Attach", "Sandbox.Layout"]
  vectors := ["attach", "layout"]
  denied := [.nftablesWrite, .storeMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl, .nixDaemon, .network]

/-- The command relay and port dial helper. -/
def exec : Program where
  name := "aos-sbx-exec"
  role := "Relays exec/job requests to PID 1 over exec.sock, validates returned PTY master " ++
    "descriptors, builds sanitized command environments, and dials sandbox loopback ports."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Init", "Sandbox.Exec", "Sandbox.Layout"]
  vectors := ["environment", "reply", "report"]
  denied := [.nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl, .nixDaemon]

/-- The journal log reader helper. -/
def logs : Program where
  name := "aos-sbx-logs"
  role := "Reads per-sandbox console entries from aos-sandbox journal and daemon audit " ++
    "records from aos-audit, read-only."
  identity := .root
  modules := ["Sandbox.Helpers", "Sandbox.Report", "Sandbox.Layout"]
  vectors := ["report", "audit"]
  denied :=
    [.nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite, .unitControl,
     .nixDaemon, .network]

/-- The shared multi-tenant host network proxy (`CONNECT` + content-addressed fetch). -/
def netProxy : Program where
  name := "aos-net-proxy"
  role := "Shared unprivileged host network trust boundary: authenticates sandboxes via " ++
    "nftables SO_MARK or UDS SO_PEERCRED/SO_PEERPIDFD, enforces hostname/SNI/IP-pinned " ++
    "CONNECT egress and hash-verified content-addressed fetches."
  identity := .system "aos-net-proxy"
  modules := ["Sandbox.NetProxy"]
  vectors := ["net-proxy"]
  denied :=
    [.hostRoot, .nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite,
     .unitControl, .nixDaemon]

/-- The per-sandbox attenuated Nix worker and REAPI v2 execution build broker. -/
def buildBroker : Program where
  name := "aos-build-broker"
  role := "Per-sandbox attenuated Nix worker and REAPI v2 execution broker: enforces immutable " ++
    "BuildScope and taint lattice, delegates live fetches to aos-net-proxy, spawns ephemeral " ++
    "workers via aos-sandboxd, and promotes outputs under openat2."
  identity := .root
  modules := ["Sandbox.NetProxy", "Sandbox.Nesting", "Sandbox.Layout"]
  vectors := ["net-proxy", "nesting", "layout"]
  denied :=
    [.nftablesWrite, .storeMount, .bindMount, .rootfsWrite, .secretRead, .auditWrite,
     .unitControl, .nixDaemon, .network]

/-- Every program of the AOS local sandbox. -/
def programs : List Program :=
  [cli, daemon, init, rootfs, tree, net, store, bind, exec, logs, netProxy, buildBroker]

/-- Without repeats, keeping the first occurrence of each name. -/
def unique : List String → List String
  | [] => []
  | name :: rest => name :: (unique rest).filter (· != name)

/-- Every module the table assigns: the shared ones, then each program's.
`tests/formal` compares this, sorted, with the files under `Sandbox/`. -/
def allModules : List String :=
  unique (shared ++ programs.flatMap (·.modules))

/-- Whether a program may hold a capability. -/
def Program.mayHold (program : Program) (capability : Capability) : Bool :=
  !program.denied.contains capability

/-! ## Completeness and uniqueness theorems -/

/-- No two programs have the same name. -/
theorem programs_distinct : (programs.map (·.name)).Nodup := by decide

/-- No model command is listed twice. -/
theorem modelCommands_distinct : modelCommands.Nodup := by decide +kernel

/-- The table's own command is distinct from every model command. -/
theorem allCommands_distinct : allCommands.Nodup := by decide +kernel

/-- Every program lists only known model commands. -/
theorem vectors_known : ∀ program ∈ programs, ∀ command ∈ program.vectors,
    command ∈ modelCommands := by decide +kernel

/-- No program lists a vector command twice. -/
theorem vectors_distinct : ∀ program ∈ programs, program.vectors.Nodup := by decide +kernel

/-- No program lists a shared module: every module is either shared or
assigned to programs, never both. -/
theorem shared_apart : ∀ program ∈ programs, ∀ name ∈ program.modules, name ∉ shared := by
  decide +kernel

/-- No program lists a module twice. -/
theorem modules_distinct : ∀ program ∈ programs, program.modules.Nodup := by decide +kernel

/-- Every model command is reproduced by at least one program. -/
theorem every_command_covered : ∀ command ∈ modelCommands,
    ∃ program ∈ programs, command ∈ program.vectors := by decide +kernel

/-- Every program names at least one module and at least one vector command. -/
theorem every_program_specified : ∀ program ∈ programs,
    program.modules ≠ [] ∧ program.vectors ≠ [] := by decide

/-! ## Privilege-separation theorems -/

/-- Only `aos-sandboxd` writes the `aos-audit` journal. -/
theorem one_audit_writer :
    (∀ program ∈ programs, program.mayHold .auditWrite = true → program = daemon) ∧
      daemon.mayHold .auditWrite = true := by decide +kernel

/-- Only `aos-sbx-net` is scoped to write the `inet aos_sbx` nftables table. -/
theorem one_nftables_writer :
    (∀ program ∈ programs, program.mayHold .nftablesWrite = true → program = net) ∧
      net.mayHold .nftablesWrite = true := by decide +kernel

/-- Only `aos-sandboxd` is scoped to read host secret files on an owner's behalf. -/
theorem one_secret_reader :
    (∀ program ∈ programs, program.mayHold .secretRead = true → program = daemon) ∧
      daemon.mayHold .secretRead = true := by decide +kernel

/-- `aos-sandbox` runs unprivileged as the caller and holds no host root,
firewall, mount, secret, audit, or unit-control capability. -/
theorem cli_unprivileged :
    cli.identity = .caller ∧ cli.mayHold .hostRoot = false ∧
      cli.mayHold .secretRead = false ∧ cli.mayHold .auditWrite = false ∧
      cli.mayHold .unitControl = false := by decide

/-- `aos-sbx-init` runs inside the sandbox payload user namespace and holds
zero host capabilities. -/
theorem init_confined :
    init.identity = .payload ∧
      ∀ cap ∈ [Capability.hostRoot, .nftablesWrite, .storeMount, .bindMount, .rootfsWrite,
        .secretRead, .auditWrite, .unitControl, .nixDaemon, .network],
        init.mayHold cap = false := by decide

/-- `aos-sbx-logs` is strictly read-only with respect to every mutating host
capability, secrets, and network. -/
theorem logs_read_only :
    logs.mayHold .nftablesWrite = false ∧ logs.mayHold .storeMount = false ∧
      logs.mayHold .bindMount = false ∧ logs.mayHold .rootfsWrite = false ∧
      logs.mayHold .secretRead = false ∧ logs.mayHold .auditWrite = false ∧
      logs.mayHold .unitControl = false ∧ logs.mayHold .network = false := by decide

/-- `aos-net-proxy` runs unprivileged as `aos-net-proxy` and holds only outbound
network capability (no host root, firewall, mount, secret, audit, or unit control). -/
theorem netProxy_unprivileged_network_only :
    netProxy.identity = .system "aos-net-proxy" ∧
      netProxy.mayHold .network = true ∧
      netProxy.mayHold .hostRoot = false ∧
      netProxy.mayHold .nftablesWrite = false ∧
      netProxy.mayHold .storeMount = false ∧
      netProxy.mayHold .bindMount = false ∧
      netProxy.mayHold .rootfsWrite = false ∧
      netProxy.mayHold .secretRead = false ∧
      netProxy.mayHold .auditWrite = false ∧
      netProxy.mayHold .unitControl = false ∧
      netProxy.mayHold .nixDaemon = false := by decide

/-- `aos-build-broker` never opens external network sockets directly (delegating
all live fetches to `aos-net-proxy`) and holds no direct firewall, mount,
rootfs, secret, audit, unit-control, or host nix-daemon capability. -/
theorem buildBroker_no_external_network :
    buildBroker.mayHold .network = false ∧
      buildBroker.mayHold .nftablesWrite = false ∧
      buildBroker.mayHold .storeMount = false ∧
      buildBroker.mayHold .bindMount = false ∧
      buildBroker.mayHold .rootfsWrite = false ∧
      buildBroker.mayHold .secretRead = false ∧
      buildBroker.mayHold .auditWrite = false ∧
      buildBroker.mayHold .unitControl = false ∧
      buildBroker.mayHold .nixDaemon = false := by decide

end Sandbox.Programs
