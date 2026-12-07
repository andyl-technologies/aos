import Sandbox.Text

/-!
# Copying trees across the boundary

A workspace seed comes from a client and an export comes from a sandbox, so
both are hostile input to `aos-sbx-tree`. The helper never interprets what a
tree holds. It reduces every tree to one small data model as it copies:
directories, regular files with one executable bit, and symbolic links.
Everything else a hostile writer can craft is dropped at the boundary.

**Seed** (`aos-sbx-tree seed`). The CLI walks the directory as the calling
user and streams it to the daemon as a BLAKE3-verified Terrane pack, which has
exactly this tree data model. The helper verifies and unpacks the pack into a
fresh `work/` with `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` beneath a directory
file descriptor, owned by the spec's user and group, with `seedMode`. No
privileged process ever walks a directory a client controls. Entry names are
checked with `validEntry`; a stream that fails, or exceeds the sandbox's quota,
fails the create and leaves nothing.

**Export** (`aos-sbx-tree export`). The helper walks `work/SUBPATH` on the
pool as root, never through a sandbox mount, with directory file descriptors
and `O_NOFOLLOW`. For each node, `exportNode` says what to write. Regular
files are reflinked (`FICLONE`); a hard link becomes an independent file;
symbolic links are recreated verbatim and never followed; extended
attributes and ACLs are not copied; owner IDs and modification times are
kept. The copy is written to `exports/.NAME.tmp` and renamed to
`exports/NAME` when complete.

* An export holds no device, FIFO, or socket (`export_kinds`).
* No file in an export is writable, set-user-ID, set-group-ID, or sticky
  (`export_mode`), so an export is the same for every reader and mapping it
  into another sandbox grants nothing.
* The copy keeps exactly one fact about a file's mode: whether its owner
  could execute it (`export_executable`).
-/

namespace Sandbox.Tree

/-- A filesystem node, as `lstat` reports it. Modes are the permission and
special bits as a number: `0o755` is 493. -/
inductive Node where
  | directory
  | file (mode : Nat)
  | symlink
  | device
  | fifo
  | socket
  deriving Repr, DecidableEq

/-- What a copy writes for a node. -/
inductive Copied where
  | directory (mode : Nat)
  | file (mode : Nat)
  | symlink
  deriving Repr, DecidableEq

/-- Whether a mode has the owner's execute bit (`0o100`). -/
def executable (mode : Nat) : Bool :=
  mode / 64 % 2 == 1

/-- What an export holds for a node, or `none` when the node is skipped.
Directories are `0o555`; files are `0o555` if their owner could execute them
and `0o444` otherwise. -/
def exportNode : Node → Option Copied
  | .directory => some (.directory 365)
  | .file mode => some (.file (if executable mode then 365 else 292))
  | .symlink => some .symlink
  | .device | .fifo | .socket => none

/-- What a seed writes for a tree entry: directories `0o755`, files `0o755` if
marked executable and `0o644` otherwise. -/
def seedMode (isExecutable : Bool) : Nat :=
  if isExecutable then 493 else 420

/-- Whether a name may be an entry of a directory being unpacked. -/
def validEntry (name : Text) : Bool :=
  !name.isEmpty && name != t!"." && name != t!".." && !name.contains '/' && !name.contains '\x00' &&
    decide (name.length ≤ 255)

/-- An export holds only directories, regular files, and symbolic links. -/
theorem export_kinds {node : Node} {copied : Copied} (h : exportNode node = some copied) :
    node = .directory ∨ node = .symlink ∨ ∃ mode, node = .file mode := by
  cases node <;> simp_all [exportNode]

/-- A file or directory in an export is readable and never writable, and has
no set-user-ID, set-group-ID, or sticky bit. -/
theorem export_mode {node : Node} {mode : Nat}
    (h : exportNode node = some (.file mode) ∨ exportNode node = some (.directory mode)) :
    mode = 292 ∨ mode = 365 := by
  cases node <;> simp_all [exportNode]
  all_goals first | omega | (split at h <;> omega) | (rcases h with h | h <;> omega)

/-- An exported file is executable exactly when its owner could execute the
original. -/
theorem export_executable (mode : Nat) :
    exportNode (.file mode) = some (.file (if executable mode then 365 else 292)) := rfl

/-- A valid directory entry name is non-empty, neither `.` nor `..`, contains
no `/` or NUL byte, and fits within Linux's 255-byte `NAME_MAX`. -/
theorem validEntry_spec {name : Text} (ok : validEntry name = true) :
    name ≠ [] ∧ name ≠ t!"." ∧ name ≠ t!".." ∧ '/' ∉ name ∧ '\x00' ∉ name ∧
      name.length ≤ 255 := by
  simp only [validEntry, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
    bne_iff_ne, ne_eq, decide_eq_true_eq] at ok
  refine ⟨ok.1.1.1.1.1, ok.1.1.1.1.2, ok.1.1.1.2, ?_, ?_, ok.2⟩
  · intro h
    have hc : name.contains '/' = true := List.contains_iff_mem.mpr h
    rw [ok.1.1.2] at hc; cases hc
  · intro h
    have hc : name.contains '\x00' = true := List.contains_iff_mem.mpr h
    rw [ok.1.2] at hc; cases hc

/-- Seed file modes never set setuid, setgid, or sticky bits (`< 512`), and are
always either `0o755` (493) or `0o644` (420). -/
theorem seedMode_safe (exec : Bool) :
    seedMode exec < 512 ∧ (seedMode exec = 493 ∨ seedMode exec = 420) := by
  cases exec <;> simp [seedMode]

example : executable 493 = true := by decide
example : executable 420 = false := by decide
example : exportNode (.file 2541) = some (.file 365) := by decide   -- 0o4755: set-user-ID dropped
example : validEntry t!".." = false := by decide
example : validEntry t!"a/b" = false := by decide

end Sandbox.Tree
