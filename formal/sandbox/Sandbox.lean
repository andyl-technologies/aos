import Sandbox.Relation
import Sandbox.Store.Closure
import Sandbox.Store.Reconcile
import Sandbox.Store.Update
import Sandbox.Lifecycle
import Sandbox.Authz
import Sandbox.Proxy
import Sandbox.Layers
import Sandbox.Activation
import Sandbox.Alloc
import Sandbox.Net
import Sandbox.Limits
import Sandbox.Exec
import Sandbox.System
import Sandbox.Confine
import Sandbox.Attach
import Sandbox.Secrets
import Sandbox.Observe
import Sandbox.Exports
import Sandbox.Caches
import Sandbox.Policy
import Sandbox.Text
import Sandbox.Addr
import Sandbox.Spec
import Sandbox.Layout
import Sandbox.HostPolicy
import Sandbox.Unit
import Sandbox.Firewall
import Sandbox.Wire
import Sandbox.Cli
import Sandbox.Tree
import Sandbox.Ids
import Sandbox.Helpers
import Sandbox.Init
import Sandbox.NixProxy
import Sandbox.Daemon
import Sandbox.Report

/-!
# The local sandbox: reference

This library is the specification of the AOS local sandbox. An implementation
is built from it alone: every program, file, name, format, order of
operations, and decision is a definition here, and every guarantee is a
theorem about those definitions.

## What to build

Ten programs, in dependency order. For each, the modules that specify it and
the `sandbox-model` commands whose vectors it must reproduce.

| Program | Specified by | Vectors |
| --- | --- | --- |
| `aos-sbx-init` | `Init`, `Confine` (PID 1's filter), `Exec` | `reply`, `commands` |
| `aos-sbx-rootfs` | `Helpers` (its calls), `Layout`, `Layers`, `Caches`, `Alloc` | `layout` |
| `aos-sbx-tree` | `Helpers`, `Tree`, `Exports` | `tree` |
| `aos-sbx-net` | `Helpers`, `Firewall`, `Net`, `Confine` (guest settings) | `firewall`, `network`, `netsteps` |
| `aos-sbx-store` | `Helpers`, `Store.Closure`, `Store.Reconcile`, `Store.Update` | `update` |
| `aos-sbx-bind` | `Helpers`, `Attach` | `attach` |
| `aos-sbx-nixproxy` | `NixProxy`, `Proxy` | `proxy` |
| `aos-sbx-exec`, `aos-sbx-logs` | `Helpers`, `Init`, `Report` | `environment`, `reply` |
| `aos-sandboxd` | `Daemon`, `Wire`, `Authz`, `Lifecycle`, `System`, `Ids`, `Spec`, `HostPolicy`, `Unit`, `Activation`, `Secrets`, `Observe`, `Report`, `Limits`, `Policy` | `procedure`, `requests`, `spec`, `admit`, `unit`, `audit`, `frame`, `activation`, `ports`, `quota` |
| `aos-sandbox` | `Cli`, `Wire`, `Init` (exit status) | `cli`, `values`, `frame`, `reply` |

Besides the programs, the host needs: the policy file (`HostPolicy`), the
host kernel settings (`Confine.hostSysctls`), a DNS stub listening on the
gateway address, a journal namespace for sandbox consoles and one for audit
records (`Report`), the slice `Layout.slice`, and one rule in the host
firewall accepting traffic from `sbx*` interfaces (`Firewall`).

## How to read it

1. `Text`, `Addr`: the text, numbers, names, paths, and addresses everything
   else is written in.
2. `Spec`, `HostPolicy`, `Layout`: what a sandbox is on disk, and what the
   administrator allows.
3. `Lifecycle`, `Authz`, `System`, `Ids`, `Wire`, `Daemon`: what the daemon
   decides and does for each request.
4. `Activation`, `Helpers`, then one module per helper: how a sandbox is
   brought up and taken down.
5. `Confine`, `Unit`, `Init`, `Exec`: what runs inside and how commands reach
   it.
6. `Cli`: the user's side.

Each module's opening comment states its design and lists its theorems.

## What is proved and what is assumed

A theorem here is about these definitions. That an implementation matches
them is checked by the vectors, on the inputs they list. That the kernel,
systemd, nftables, and Nix behave as the definitions assume is checked by
VM tests; `docs/engineering/sandbox/formal-model.md` lists each assumption.
The JSON encodings are fixed by the `Reference` library, which is tested but
not proved.
-/
