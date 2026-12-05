import Hub.Effect.Guard
import Hub.Effect.Invariant
import Hub.Effect.Receipt
import Hub.Effect.Counterexample
import Hub.Effect.System

/-!
# Effects with unknown outcomes

A request to an object store can end without the sender learning whether it
took effect. This is the Hub's protocol for that: one durable guard per
physical key that serializes every visible change of the key, fences the key
while an outcome is unknown, and always has a sound way to end the fence.

* `Hub.Effect.Guard`: the protocol for one key. State, events, the guard of
  each event, the executable check, and the one platform assumption.
* `Hub.Effect.Invariant`: what holds in every reachable state, the safety
  theorems that follow, and the proof that the fence always ends.
* `Hub.Effect.Receipt`: retries, when a receipt may be retired, and what a
  database restore can and cannot do.
* `Hub.Effect.Counterexample`: the protocol with one rule dropped at a time,
  and what goes wrong.
* `Hub.Effect.System`: one guard per key; an unknown outcome at one key
  never blocks another.

The object store itself, and why a guard is needed for deletion at providers
without a conditional DELETE, is `Hub.Store`.
-/
