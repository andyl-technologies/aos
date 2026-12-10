import Reference.Oci.Mechanisms
import Reference.Oci.Registry

/-!
# Reference commands: the OCI registry

The commands of the OCI registry, in one list.

* `Reference.Oci.Mechanisms`: `oci-upload`, `oci-manifest`, `oci-inventory`,
  `oci-gc`, `oci-delete-registry`, `oci-quota`, and `oci-repair` replay one
  mechanism on its own.
* `Reference.Oci.Registry`: `registry-oci` replays the composite, every
  mechanism on one registry, from the empty registry.
-/

namespace Reference.Oci

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  mechanismCommands ++ [("registry-oci", Registry.run)]

end Reference.Oci
