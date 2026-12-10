import Reference.Control.PlanApply
import Reference.Control.TopologyOperation
import Reference.Control.Revision
import Reference.Control.Outbox
import Reference.Control.Webhook
import Reference.Control.Quota
import Reference.Control.Method
import Reference.Control.Assessment

/-!
# Reference commands: the control plane

`plan-apply`, `topology-operation`, `revision`, `outbox`, `webhook`, `quota`,
`method-class`, and `assessment`, one module each under `Reference/Control/`.
Each module documents its command's input and output shape and exports its own
one-entry command table. `Reference.Control.Common` describes what the commands
have in common.
-/

namespace Reference.Control

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  PlanApply.commands ++ TopologyOperation.commands ++ Revision.commands ++ Outbox.commands ++
    Webhook.commands ++ Quota.commands ++ Method.commands ++ Assessment.commands

end Reference.Control
