import Reference.Publish.Core
import Reference.Publish.History
import Reference.Publish.Upkeep
import Reference.Publish.Restore
import Reference.Publish.Registry
import Reference.Publish.RegistryUpkeep
import Reference.Publish.RegistryRestore
import Reference.Publish.Placements
import Reference.Publish.PackAdmission

/-!
# Reference commands: publication

The commands of `Hub.Publish`, by module:

* `Reference.Publish.Core`: one row at a time. `write-authority`,
  `publication-manifest`, `publication`, `index`, `channel`, `release-chain`,
  `staged-release`, `mirror-import`.
* `Reference.Publish.History`: `release-history`, the release chain and the
  channel's attestations with pruning.
* `Reference.Publish.Upkeep`: `publication-upkeep`, publications with
  pruning and the catch-up of a placement.
* `Reference.Publish.Restore`: `publication-restore` and
  `publication-rollout`, publications across a database restore and across a
  rolling deploy.
* `Reference.Publish.Registry`: `registry`, the seven rows as one registry.
* `Reference.Publish.RegistryUpkeep`: `registry-upkeep`, pruning in the
  registry.
* `Reference.Publish.RegistryRestore`: `registry-restore` and
  `registry-rollout`, the registry across a database restore and across a
  rolling deploy.
* `Reference.Publish.Placements`: `registry-placements`, attaching, draining,
  and removing a placement.
* `Reference.Publish.PackAdmission`: `pack-admission`, two-tier tenant-fair
  admission control for Git pack publication uploads.
-/

namespace Reference.Publish

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  coreCommands ++ History.commands ++ Upkeep.commands ++ Restore.commands ++ Registry.commands
    ++ RegistryUpkeep.commands ++ RegistryRestore.commands ++ Placements.commands
    ++ PackAdmission.commands

end Reference.Publish
