import Reference.Cache.Pipeline
import Reference.Cache.Replication
import Reference.Cache.Multipart

/-!
# Reference commands: the binary cache

The command table of the binary cache area. The commands themselves are in
the modules below; each replays steps through the model's own definitions
and decides nothing itself.

* `Reference.Cache.Pipeline`: `cache-roots`, `cache-tickets`,
  `cache-inventory`, `cache-gc`, and `cache-deletion`, the pipeline of
  `Hub.Cache.Protocol` from upload to physical deletion, and the readers and
  writers the other modules share.
* `Reference.Cache.Replication`: `cache-replication`, copies between
  placements, completeness marks, and repair (`Hub.Cache.Replicate`).
* `Reference.Cache.Multipart`: `cache-multipart`, multipart uploads
  (`Hub.Cache.Multipart`).
-/

namespace Reference.Cache

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  pipelineCommands ++ replicationCommands ++ multipartCommands

end Reference.Cache
