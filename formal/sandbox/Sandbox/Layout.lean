import Sandbox.Text

/-!
# Names and places

Every file, directory, unit, and interface the sandbox runtime creates, as a
function of a sandbox's identifier. Nothing is named after text a user
chose except a snapshot, an export, an attachment, a secret, and a socket,
each of which is a `Text.validName` and so one path component.

## Persistent state: `/var/lib/aos-sandbox`

Root-owned, mode 0700, on the XFS pool. The whole tree is the daemon's; no
user and no sandbox can read it directly.

| Path | Contents | Written by |
| --- | --- | --- |
| `lock` | Host-wide lock for create, fork, and remove. | `flock` only |
| `next-id` | The next sandbox identifier, in decimal. Only ever increases. | daemon |
| `sandboxes/ID/` | One sandbox. Its XFS project is `Alloc.projectId` of its slot, inherited by everything beneath. | daemon |
| `sandboxes/ID/lock` | The sandbox's lock: exclusive for a request that changes it, shared for status. | `flock` only |
| `sandboxes/ID/meta.json` | `{"id", "owner", "slot", "created"}`. Written once at creation. | daemon |
| `sandboxes/ID/spec.json` | The spec (`Spec`). Replaced by write, fsync, rename, fsync of the directory. | daemon |
| `sandboxes/ID/access.json` | The grant list (`Authz.Grant`), numeric IDs. Replaced the same way. | daemon |
| `sandboxes/ID/upper/`, `overlay-work/` | The overlay's upper and work directories; stored IDs are the sandbox's view. | `aos-sbx-rootfs` |
| `sandboxes/ID/work/` | The workspace, mounted at `/work`. | `aos-sbx-rootfs`, `aos-sbx-tree` |
| `sandboxes/ID/gcroots/` | One symbolic link per registered store root, each an indirect GC root. | `aos-sbx-store` |
| `sandboxes/ID/snapshots/NAME/` | `upper/`, `work/`, `roots.json`, `gcroots/`: one snapshot. | `aos-sbx-rootfs` |
| `sandboxes/ID/exports/NAME/` | One export: an immutable tree. | `aos-sbx-tree` |
| `sandboxes/ID/caches/N/` | `data/` and `overlay-work/` of the spec's Nth cache. | `aos-sbx-rootfs` |

A directory whose name starts with `.` under `snapshots/` or `exports/` is an
unfinished copy; the next helper run deletes it. A name never starts with
`.` (`Text.validName_not_option`), so it cannot collide with one.

A removed sandbox has no directory. Its identifier stays used because
`next-id` is above it (`Ids`).

## Runtime state: `/run/aos-sandbox`

On the host's `/run`; gone at reboot.

| Path | Contents |
| --- | --- |
| `daemon.sock` | The daemon's socket (`Wire`), mode 0666: identity comes from the kernel, not from file permissions. |
| `netns/ID` | The sandbox's network namespace, bind-mounted. |
| `ID/root/` | The mounted root filesystem nspawn starts from. |
| `ID/store/` | Store staging: one bind mount per visible store path; slave-bound at `/nix/store`. |
| `ID/mnt/` | Attachment staging: one mount per attachment; slave-bound at `/mnt`. |
| `ID/exec.sock` | PID 1's command socket (`Init`), mode 0600, never visible inside. |
| `ID/nix.sock` | The Nix proxy's socket, bound at `/nix/var/nix/daemon-socket/socket`. |
| `ID/secrets/NAME` | A secret value staged for one start; removed once the unit is active. |
| `ID/sockets/NAME` | A forwarded socket's listener; the directory is bound at `/run/host/sockets`. |
| `ID/resolv.conf` | Names the gateway when the spec has `dns`; empty otherwise. |
| `views/UID/ID/NAME/` | A host view of an export for its owner: read-only, no-exec. |

## Units and interfaces

| Name | What |
| --- | --- |
| `aos-sandbox.slice` | Holds every sandbox unit; carries the host-wide memory and CPU caps. |
| `aos-sandbox-ID.service` | The sandbox: a transient unit running `systemd-nspawn` (`Unit`). |
| `aos-sandbox-ID-pub-N.socket`, `.service` | The spec's Nth published port. |
| `aos-sandbox-ID-sock-NAME.socket`, `.service` | One forwarded socket. |
| `aos-sandbox-ID-nix.service` | `aos-sbx-nixproxy` for this sandbox. |
| `sbxID` | The host end of the sandbox's interface; the sandbox end is `host0`. |

Identifiers are never reused, so a unit name, an interface name, and a
journal match on a unit name each mean one sandbox forever.
-/

namespace Sandbox.Layout

open Text

/-- The persistent state directory. -/
def stateRoot : Text := t!"/var/lib/aos-sandbox"

/-- The runtime state directory. -/
def runRoot : Text := t!"/run/aos-sandbox"

/-- The largest identifier a sandbox may have, exclusive. It keeps an
interface name within the kernel's 15 characters. The daemon answers
`exhausted` to a create or fork once `next-id` reaches it. -/
def maxId : Nat := 10 ^ 12

/-- A sandbox's persistent directory. -/
def sandboxDir (id : Nat) : Text :=
  stateRoot ++ t!"/sandboxes/" ++ decimal id

/-- A sandbox's runtime directory. -/
def runDir (id : Nat) : Text :=
  runRoot ++ t!"/" ++ decimal id

/-- A file or directory of one sandbox's persistent state. -/
inductive Item where
  | lock
  | record
  | spec
  | access
  | upper
  | overlayWork
  | work
  | gcroots
  | snapshot (name : Text)
  | exported (name : Text)
  | cache (index : Nat)

/-- An item's path beneath the sandbox directory. -/
def Item.relative : Item → Text
  | .lock => t!"lock"
  | .record => t!"meta.json"
  | .spec => t!"spec.json"
  | .access => t!"access.json"
  | .upper => t!"upper"
  | .overlayWork => t!"overlay-work"
  | .work => t!"work"
  | .gcroots => t!"gcroots"
  | .snapshot name => t!"snapshots/" ++ name
  | .exported name => t!"exports/" ++ name
  | .cache index => t!"caches/" ++ decimal index

/-- An item's path. -/
def Item.path (id : Nat) (item : Item) : Text :=
  sandboxDir id ++ t!"/" ++ item.relative

/-- A piece of one sandbox's runtime state. -/
inductive Runtime where
  | root
  | store
  | mnt
  | execSocket
  | nixSocket
  | secrets
  | secret (name : Text)
  | sockets
  | socket (name : Text)
  | resolvConf

def Runtime.relative : Runtime → Text
  | .root => t!"root"
  | .store => t!"store"
  | .mnt => t!"mnt"
  | .execSocket => t!"exec.sock"
  | .nixSocket => t!"nix.sock"
  | .secrets => t!"secrets"
  | .secret name => t!"secrets/" ++ name
  | .sockets => t!"sockets"
  | .socket name => t!"sockets/" ++ name
  | .resolvConf => t!"resolv.conf"

def Runtime.path (id : Nat) (item : Runtime) : Text :=
  runDir id ++ t!"/" ++ item.relative

/-- The daemon's socket. -/
def daemonSocket : Text := runRoot ++ t!"/daemon.sock"

/-- The file holding the next identifier. -/
def nextIdFile : Text := stateRoot ++ t!"/next-id"

/-- The host-wide lock. -/
def hostLock : Text := stateRoot ++ t!"/lock"

/-- A sandbox's network namespace. -/
def netns (id : Nat) : Text :=
  runRoot ++ t!"/netns/" ++ decimal id

/-- A host view of an export. -/
def view (owner id : Nat) (name : Text) : Text :=
  runRoot ++ t!"/views/" ++ decimal owner ++ t!"/" ++ decimal id ++ t!"/" ++ name

/-- The slice of every sandbox unit. -/
def slice : Text := t!"aos-sandbox.slice"

/-- A sandbox's unit. -/
def unit (id : Nat) : Text :=
  t!"aos-sandbox-" ++ decimal id ++ t!".service"

/-- The units of a sandbox's Nth published port, without their suffix. -/
def publishUnit (id index : Nat) : Text :=
  t!"aos-sandbox-" ++ decimal id ++ t!"-pub-" ++ decimal index

/-- The units of a forwarded socket, without their suffix. -/
def socketUnit (id : Nat) (name : Text) : Text :=
  t!"aos-sandbox-" ++ decimal id ++ t!"-sock-" ++ name

/-- A sandbox's Nix proxy unit. -/
def proxyUnit (id : Nat) : Text :=
  t!"aos-sandbox-" ++ decimal id ++ t!"-nix.service"

/-- The host end of a sandbox's interface. -/
def interface (id : Nat) : Text :=
  t!"sbx" ++ decimal id

/-- The sandbox end of every sandbox's interface. -/
def guestInterface : Text := t!"host0"

theorem maxId_digits : maxId ≤ 10 ^ maxDigits := by decide

/-- Two sandboxes never share a directory. -/
theorem sandboxDir_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : sandboxDir a = sandboxDir b) : a = b :=
  decimal_injective (List.append_cancel_left same) (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- Two sandboxes never share a unit name, so a journal match on a unit means
one sandbox. -/
theorem unit_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : unit a = unit b) : a = b := by
  have inner : decimal a = decimal b := by simpa [unit] using same
  exact decimal_injective inner (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- Two sandboxes never share an interface name. -/
theorem interface_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : interface a = interface b) : a = b :=
  decimal_injective (List.append_cancel_left same) (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- An interface name fits the kernel's limit of 15 characters. -/
theorem interface_length {id : Nat} (small : id < maxId) : (interface id).length ≤ 15 := by
  have digits : (digitsRev id).length ≤ 12 := digitsRev_length 11 id small
  simp only [interface, decimal, List.length_append, List.length_map, List.length_reverse,
    List.length_cons, List.length_nil]
  omega

/-- Two sandboxes never share a runtime directory. -/
theorem runDir_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : runDir a = runDir b) : a = b :=
  decimal_injective (List.append_cancel_left same) (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- Two sandboxes never share a network namespace path. -/
theorem netns_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : netns a = netns b) : a = b :=
  decimal_injective (List.append_cancel_left same) (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- Two sandboxes never share a Nix proxy unit name. -/
theorem proxyUnit_injective {a b : Nat} (small : a < maxId) (small' : b < maxId)
    (same : proxyUnit a = proxyUnit b) : a = b := by
  have inner : decimal a = decimal b := by simpa [proxyUnit] using same
  exact decimal_injective inner (Nat.lt_of_lt_of_le small maxId_digits)
    (Nat.lt_of_lt_of_le small' maxId_digits)

/-- A sandbox unit name and a Nix proxy unit name never collide, for any two
sandbox identifiers. -/
theorem unit_ne_proxyUnit (a b : Nat) : unit a ≠ proxyUnit b := by
  intro eq
  simp only [unit, proxyUnit, List.append_assoc] at eq
  have tail : decimal a ++ t!".service" = decimal b ++ t!"-nix.service" :=
    List.append_cancel_left eq
  have hrev := congrArg List.reverse tail
  simp only [List.reverse_append] at hrev
  have hdrop : (t!".service").reverse ++ (decimal a).reverse =
      (t!".service").reverse ++ ((t!"-nix").reverse ++ (decimal b).reverse) := by
    simpa [List.append_assoc] using hrev
  have hc := List.append_cancel_left hdrop
  cases ha : (decimal a).reverse with
  | nil =>
    have := digitsRev_ne_nil a
    simp [decimal] at ha
    exact this ha
  | cons ch rest =>
    rw [ha] at hc
    simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append,
      List.cons.injEq] at hc
    have hmem : ch ∈ decimal a := List.mem_reverse.mp (by simp [ha])
    have hdig := decimal_digits a ch hmem
    rw [hc.1] at hdig
    simp [digitValue] at hdig

/-- Distinct sandboxes never share any persistent item path (even across
different items, because the sandbox directory component is decimal-only and
delimited by `/`). -/
theorem Item.path_sandbox_injective {a b : Nat} {itemA itemB : Item}
    (small : a < maxId) (small' : b < maxId)
    (same : Item.path a itemA = Item.path b itemB) : a = b := by
  have noSlash : ∀ n, '/' ∉ decimal n := fun n mem => by
    have := decimal_digits n '/' mem
    simp [digitValue] at this
  have hre : (stateRoot ++ t!"/sandboxes/") ++ (decimal a ++ '/' :: itemA.relative) =
      (stateRoot ++ t!"/sandboxes/") ++ (decimal b ++ '/' :: itemB.relative) := by
    simpa [Item.path, sandboxDir, List.append_assoc] using same
  have hstrip := List.append_cancel_left hre
  have hsplit := congrArg (splitOn '/') hstrip
  rw [splitOn_append_sep (noSlash a), splitOn_append_sep (noSlash b)] at hsplit
  exact decimal_injective (List.cons.inj hsplit).1
    (Nat.lt_of_lt_of_le small maxId_digits) (Nat.lt_of_lt_of_le small' maxId_digits)

/-- Distinct sandboxes never share any runtime item path. -/
theorem Runtime.path_sandbox_injective {a b : Nat} {itemA itemB : Runtime}
    (small : a < maxId) (small' : b < maxId)
    (same : Runtime.path a itemA = Runtime.path b itemB) : a = b := by
  have noSlash : ∀ n, '/' ∉ decimal n := fun n mem => by
    have := decimal_digits n '/' mem
    simp [digitValue] at this
  have hre : (runRoot ++ t!"/") ++ (decimal a ++ '/' :: itemA.relative) =
      (runRoot ++ t!"/") ++ (decimal b ++ '/' :: itemB.relative) := by
    simpa [Runtime.path, runDir, List.append_assoc] using same
  have hstrip := List.append_cancel_left hre
  have hsplit := congrArg (splitOn '/') hstrip
  rw [splitOn_append_sep (noSlash a), splitOn_append_sep (noSlash b)] at hsplit
  exact decimal_injective (List.cons.inj hsplit).1
    (Nat.lt_of_lt_of_le small maxId_digits) (Nat.lt_of_lt_of_le small' maxId_digits)

example : Item.path 42 .spec = t!"/var/lib/aos-sandbox/sandboxes/42/spec.json" := by decide
example : Item.path 42 (.snapshot t!"before") =
    t!"/var/lib/aos-sandbox/sandboxes/42/snapshots/before" := by decide
example : Runtime.path 42 .execSocket = t!"/run/aos-sandbox/42/exec.sock" := by decide
example : unit 42 = t!"aos-sandbox-42.service" := by decide
example : interface 42 = t!"sbx42" := by decide

end Sandbox.Layout
