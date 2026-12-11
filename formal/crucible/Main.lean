import Reference.Core
import Reference.NodeContract
import Reference.Programs
import Reference.Protocol
import Reference.Run

/-!
# `crucible-model`

Executable reference model and `crucible.formal-oracle.v1` oracle server for
Crucible. Every command evaluates the exact `Crucible.*` definitions that the
Lean theorems are proved about.

| Reference module | Area | Model namespace |
| --- | --- | --- |
| `Reference.Core` | Time grids, RNG domains, delivery keys, digests, trace profiles | `Crucible.Core.*` |
| `Reference.NodeContract` | Whole-world activation barrier | `Crucible.NodeContract` |
| `Reference.Programs` | Nine-program boundary table | `Crucible.Programs` |
| `Reference.Protocol` | `crucible.formal-oracle.v1` `serve` / `check-trace` | `Crucible.Core.Machine` |
-/

open Reference

/-- Every vector command of `crucible-model`. -/
def commands : List Command :=
  Core.commands ++ NodeContract.commands ++ Programs.commands

/-- Every stateful oracle model exposed by `serve` and `check-trace`. -/
def oracles : List Protocol.OracleModel :=
  [NodeContract.oracleModel]

def main (args : List String) : IO UInt32 :=
  runMain "crucible-model" commands oracles args
