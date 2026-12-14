import Reference.Kernels.Core
import Reference.Kernels.Paths
import Reference.Kernels.Request

/-!
# Reference commands for the retention and delivery kernels

The command table of the retention and delivery area:

* `Reference.Kernels.Core`: `semver`, `retention-requirement`,
  `retention-select`, `route-match`, `http-evaluate`, and `http-range`.
* `Reference.Kernels.Request`: `endpoint-origin` and `http-headers`.
* `Reference.Kernels.Paths`: `oci-path` and `retention-document`.
-/

namespace Reference.Kernels

/-- The commands this area adds to `hub-model`. -/
def commands : List Reference.Command :=
  coreCommands ++ requestCommands ++ pathCommands

end Reference.Kernels
