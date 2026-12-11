import Reference.Control
import Reference.Iam
import Reference.Kernels
import Reference.Programs
import Reference.Runtime

/-!
# `hub-model`

The executable reference model. `hub-model COMMAND INPUT` reads one JSON input
and prints the model's answer, computed by the same definitions the theorems
are about. Every model command listed here has checked-in vectors under
`vectors/` that are replayed both by `hub-model replay vectors` and by the Rust
conformance test suites under `crates/hub/`.

| Reference module | Area | Model namespace |
| --- | --- | --- |
| `Reference.Iam` | Authorization and canonical scope keys | `Hub.Iam` |
| `Reference.Kernels` | Retention selectors and delivery decisions | `Hub.Retention`, `Hub.Delivery` |
| `Reference.Control` | Webhook signing and delivery | `Hub.Control` |
| `Reference.Runtime` | Hybrid ingress, storage work, key rotation, rolling deploys | `Hub.Runtime` |
| `Reference.Programs` | The program table | `Hub.Programs` |
-/

open Reference

/-- Every command of `hub-model`. -/
def commands : List Command :=
  Iam.commands ++ Kernels.commands ++ Control.commands ++ Runtime.commands ++ Programs.commands

def main (args : List String) : IO UInt32 :=
  runMain "hub-model" commands args
