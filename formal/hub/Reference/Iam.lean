import Reference.Iam.Core
import Reference.Iam.Policy
import Reference.Iam.Identity
import Reference.Iam.Joined

/-!
# Reference commands: identity

The commands of `Hub.Iam`, gathered from four modules:

| Module | Commands |
| --- | --- |
| `Reference.Iam.Core` | `iam-allow`, `iam-owners`, `iam-gate`, `iam-credentials` |
| `Reference.Iam.Policy` | `iam-scope`, `iam-ceiling`, `iam-reparent`, `iam-password`, `iam-signup`, `iam-claims`, `iam-restore`, `iam-reuse` |
| `Reference.Iam.Identity` | `iam-identity` |
| `Reference.Iam.Joined` | `iam-joined`, `iam-mint` |

Each module documents its commands' inputs and outputs.
-/

namespace Reference.Iam

/-- The commands this area adds to `hub-model`. -/
def commands : List Reference.Command :=
  coreCommands ++ policyCommands ++ identityCommands ++ joinedCommands

end Reference.Iam
