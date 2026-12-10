import Hub.Control.Version
import Hub.Control.VersionSet
import Hub.Control.Plan
import Hub.Control.PlanInvariant
import Hub.Control.Canonical
import Hub.Control.Operation
import Hub.Control.Revision
import Hub.Control.RevisionInvariant
import Hub.Control.Outbox
import Hub.Control.OutboxInvariant
import Hub.Control.Subscription
import Hub.Control.SubscriptionInvariant
import Hub.Control.OutboxRetention
import Hub.Control.OutboxRetentionInvariant
import Hub.Control.Webhook
import Hub.Control.Quota
import Hub.Control.Config
import Hub.Control.Assessment
import Hub.Control.Audit
import Hub.Control.Method
import Hub.Control.MethodManifest
import Hub.Control.MethodTable
import Hub.Control.AuditComplete
import Hub.Control.Counterexample
import Hub.Control.CounterexampleRetry

/-!
# The control plane

Every durable management mutation of the Hub is reviewed, applied once, and
recorded. This area specifies how.

## How the modules fit together

* **Which protocol protects which method.** `Hub.Control.Method` gives every
  API method a class and the protocol that makes that class safe;
  `Hub.Control.MethodTable` is the table of all 476 methods, checked;
  `Hub.Control.MethodManifest` compares an implementation's manifest with it.
* **Plan and apply.** `Hub.Control.Version` is the resource version token and
  `Hub.Control.VersionSet` the all-or-none write of several resources.
  `Hub.Control.Plan` and `Hub.Control.PlanInvariant` specify plan, reserve,
  commit, expire, and prune over a change set and prove a reviewed plan takes
  effect at most once, as reviewed, or not at all. `Hub.Control.Canonical`
  fixes the bytes the confirmation hash and the webhook signature cover.
* **Work after the transaction.** `Hub.Control.Operation` specifies topology
  operations as leased, fenced jobs, and `Hub.Control.Revision` with
  `Hub.Control.RevisionInvariant` the head-plus-revisions resources they
  activate.
* **Record and announce.** `Hub.Control.Outbox` and
  `Hub.Control.OutboxInvariant` give every mutation exactly one outbox event
  and one audit record; `Hub.Control.AuditComplete` states that over the
  method table. `Hub.Control.Subscription` decides which webhooks receive an
  event, `Hub.Control.Webhook` delivers it, and `Hub.Control.OutboxRetention`
  says when the event and its deliveries may be deleted. `Hub.Control.Audit`
  covers the audit log's own retention.
* **Limits, assessments, and change history.** `Hub.Control.Quota`,
  `Hub.Control.Config`, and `Hub.Control.Assessment`.
* **Why each rule is there.** `Hub.Control.Counterexample` and
  `Hub.Control.CounterexampleRetry` replay the protocol with one rule dropped.

Each module opens with its design, what backs each guard, what it assumes,
and a list of its theorems.
-/
