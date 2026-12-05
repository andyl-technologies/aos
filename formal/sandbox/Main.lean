import Reference.Abstract
import Reference.Concrete
import Reference.WireJson
import Reference.Extended

/-!
# `sandbox-model`

The executable reference model. `sandbox-model COMMAND INPUT` reads one JSON
input and prints the model's answer, computed by the same definitions the
theorems are about. An implementation of each runtime part must reproduce
the checked-in vectors of the commands that cover it.

| Command | Runtime part | Model definitions |
| --- | --- | --- |
| `cli` | `aos-sandbox` | `Cli.parse` |
| `values` | `aos-sandbox` | `Cli.rule?`, `Cli.publish?`, `Cli.size?`, `Cli.canonical`, ... |
| `frame` | `aos-sandbox`, `aos-sandboxd` | `Wire.encode`, `Wire.decode` |
| `request` | `aos-sandbox`, `aos-sandboxd` | `Wire.Request.verb`, `Wire.Request.kind` |
| `spec` | `aos-sandboxd` | `Spec.problems`, `HostPolicy.refusals` |
| `requests` | `aos-sandboxd` | `Observe.step`, `Observe.grant` |
| `admit` | `aos-sandboxd` | `Daemon.admit`, `Alloc` |
| `procedure` | `aos-sandboxd` | `Daemon.procedure`, `Daemon.recovery` |
| `unit` | `aos-sandboxd` | `Unit.properties`, `Unit.argv` |
| `layout` | every part | `Layout` |
| `audit` | `aos-sandboxd` | `Report.Audit.fields`, `Wire.Result.exitCode` |
| `activation` | `aos-sandboxd` | `Activation.run`, `Activation.recover` |
| `ports` | `aos-sandboxd` | `Net.mayPublish`, `Net.publish` |
| `quota` | `aos-sandboxd` | `Limits.admit` |
| `firewall` | `aos-sbx-net` | `Firewall.install`, `Firewall.remove`, `Firewall.verdict` |
| `network` | `aos-sbx-net` | `Net.render`, `Net.verdict` |
| `netsteps` | `aos-sbx-net` | `Net.Step.apply` |
| `update` | `aos-sbx-store` | `Store.closure?`, `Store.procedure` |
| `proxy` | `aos-sbx-nixproxy` | `NixProxy.classify` |
| `attach` | `aos-sbx-bind` | `Attach.reconcile` |
| `tree` | `aos-sbx-tree` | `Tree.exportNode`, `Tree.validEntry` |
| `environment` | `aos-sbx-exec` | `Init.environment` |
| `reply` | `aos-sbx-exec`, `aos-sandbox` | `Init.Reply.decode`, `Init.exitStatus` |
| `commands` | `aos-sbx-init` | `Exec.step` |

The `Reference` library documents each command's input and output. It only
translates JSON; it decides nothing itself.
-/

open Lean Reference

def commands : List (String × (Json → Except String Json)) :=
  [("update", Update.run), ("requests", Requests.run), ("network", Network.run),
   ("netsteps", NetSteps.run), ("ports", Ports.run), ("activation", Activation.run),
   ("attach", Attach.run), ("commands", Commands.run), ("quota", Quota.run),
   ("spec", SpecCheck.run), ("unit", UnitRender.run), ("firewall", FirewallRender.run),
   ("cli", CliParse.run), ("values", Values.run), ("procedure", Procedure.run),
   ("frame", Frames.frame), ("reply", Frames.reply), ("proxy", ProxyTable.run),
   ("tree", TreeCopy.run), ("layout", Places.run), ("admit", Admission.run),
   ("environment", Environment.run), ("audit", AuditRecord.run),
   ("request", WireJson.run), ("programs", ProgramsCmd.run),
   ("confine", ConfineCmd.run), ("ids", IdsCmd.run), ("report", ReportCmd.run),
   ("disclosure", DisclosureCmd.run), ("exports", ExportsCmd.run),
   ("layers", LayersCmd.run), ("secrets", SecretsCmd.run),
   ("caches", CachesCmd.run), ("proxy-session", ProxySessionCmd.run)]

def usage : IO UInt32 := do
  IO.eprintln s!"usage: sandbox-model COMMAND INPUT\ncommands: {" ".intercalate (commands.map (·.1))}"
  return 2

def main (args : List String) : IO UInt32 := do
  match args with
  | [name, path] =>
    match commands.lookup name with
    | none => usage
    | some run =>
      let text ← IO.FS.readFile path
      match Json.parse text >>= run with
      | .error message =>
        IO.eprintln s!"sandbox-model: {path}: {message}"
        return 2
      | .ok output =>
        IO.println output.pretty
        return 0
  | _ => usage
