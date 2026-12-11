import Reference.Iam.Core
import Reference.Iam.Policy

/-!
# Reference commands: identity

The Rust-replayed commands of `Hub.Iam`:

| Module | Commands |
| --- | --- |
| `Reference.Iam.Core` | `iam-allow` |
| `Reference.Iam.Policy` | `iam-scope`, `iam-ceiling`, `iam-mint` |
-/

namespace Reference.Iam

/-- The commands this area adds to `hub-model`. -/
def commands : List Reference.Command :=
  coreCommands ++ policyCommands

end Reference.Iam
