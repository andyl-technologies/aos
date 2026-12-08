import Reference.Kernels.Core
import Reference.Kernels.Request
import Reference.Kernels.Paths

/-!
# Reference commands for the retention and delivery kernels

The command table of the retention and delivery area. The commands live in
three files:

* `Reference.Kernels.Core`: `semver`, `retention-requirement`,
  `retention-select`, `route-match`, `placement-read`, `http-evaluate`, and
  `http-range`, with the JSON helpers the other two share.
* `Reference.Kernels.Request`: `target-decode`, `endpoint-origin`, and
  `http-headers`, which turn request text into typed values.
* `Reference.Kernels.Paths`: `redirect-grant`, `outbound-redirect`,
  `image-read`, `oci-path`, `oci-namespace`, `placement-probe`, and
  `retention-document`.

Each command reads one JSON input and answers with the definitions of
`Hub.Retention` and `Hub.Delivery`; the adapter decides nothing itself.
-/

namespace Reference.Kernels

/-- The commands this area adds to `hub-model`. -/
def commands : List Reference.Command :=
  coreCommands ++ requestCommands ++ pathCommands

end Reference.Kernels
