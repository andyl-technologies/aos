import Reference.Control.Webhook

/-!
# Reference commands: the control plane

Exports `webhook` for Rust conformance replay against `Hub.Control.Webhook`.
-/

namespace Reference.Control

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  Webhook.commands

end Reference.Control
