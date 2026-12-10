# Formal model theorems: Object store and effects

This page is part of [What is proved](README.md), which explains how to
read it. It covers `Hub.Store` and `Hub.Effect`: what one object-store
placement answers, and the per-key guard that serializes every visible change
of a key, fences the key while a request's outcome is unknown, and always has
a sound way to end the fence. The central claim is that at most one request
can still take effect at a key, that settlement after a stated wait reads
exactly whether it did, and that every pending intent is settled. Start
reading the Lean from
[`Hub.Effect`](../../../../formal/hub/Hub/Effect.lean), whose opening comment
carries the area's module map and reading order;
[`Hub.Store`](../../../../formal/hub/Hub/Store.lean) is the provider the
guard writes to.

## Modules

### The object store

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Store` | One placement (a bucket and prefix) as the Hub sees it: objects with digest, size, strong ETag, provider upload version, and writer metadata; PUT, HEAD, GET with `If-Match`, DELETE, and conditional DELETE in three provider classes (`DeleteClass`); LIST with lag; the capability probe; and read-compare-delete (`splitDelete`). Only the upload version identifies one upload. | `identical_upload_differs`, `etag_size_accepts_replacement`: two uploads of the same bytes share digest, size, and tag and differ only in upload version, so a comparison of tag and size accepts a replacement. `conditional_delete_spares_replacement`: a conditional delete naming a reviewed object removes nothing written since. `split_delete_serialized`: read, compare, unconditional delete equals a conditional delete when nothing in between writes the key. `probe_accepts_conditional`, `probe_rejects_ignored`, `probe_rejects_unsupported`, `probe_leaves_keys`: the probe passes exactly the provider class with an atomic condition and leaves nothing behind. `listing_shows_settled`, `listing_may_omit_fresh`: a listing shows objects older than the lag and may omit younger ones. |

### The guard for one key

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Effect` | The area root: imports the nine modules below and carries the module map. | None; the module only imports. |
| `Hub.Effect.Guard` | The guard's protocol for one key: timing, state, events (begin, dispatch, land, drop, acknowledge, replay, crash, settle, advance, finish, release, retire, database restore), the guard of each event, the executable check, and the one platform assumption, stated as the guard of the land event. | `Timing.standard_valid`: the proposed constants satisfy the timing requirement. `check_iff`, `replay_star`: the check accepts exactly the allowed events and an accepted list is a run. `replay_changes_nothing`: answering a retry from its receipt changes no state. `restoreSql_keeps_guard`: a database restore changes only the callers' own records. |
| `Hub.Effect.Invariant` | The invariant `Inv` of one key: at most one request can still take effect and it belongs to the pending intent; until it does the provider holds what the guard last recorded; a pending deletion names the current incarnation. The safety corollaries and the proof that the fence ends. | `Inv.reach`: the invariant holds in every reachable state, after a crash, a retirement, and a database restore included. `land_only_pending`, `one_at_a_time`, `quiet_without_intent`: no two visible mutations interleave. `settle_sound`, `settle_reads_truth`: after settlement nothing in flight can land, and what settlement reads is exactly whether the request took effect. `changes_counted`, `settled_matches_provider`: the incarnation counts the provider's visible changes. `delete_removes_reviewed`: a deletion that lands removes the incarnation it reviewed. |
| `Hub.Effect.Receipt` | Retries and receipts: a held receipt answers every retry; a receipt is retired only after the caller's record is terminal, the caller released it, and the receipt wait has passed; what the guard never resets; what a database restore can and cannot do. | `receipt_answers_retry`: while a receipt is held its operation cannot begin again. `dispatched_once`: in every run without a database restore each operation is dispatched at most once. `counters_monotone`, `counters_never_fall`: the incarnation and the attempt counter never decrease, across retirement, crash, and restore. `retire_keeps_guard`: retirement removes one receipt and nothing else. `stale_delete_refused`: a deletion naming an incarnation the counter has passed can never begin, restores included. |
| `Hub.Effect.Counterexample` | The protocol with one rule dropped at a time (`Rules`: unbounded latency, early settlement, fence expiry, early retirement) and a short run for each that ends in a state the protocol never reaches; and the restore run that shows why at-most-once dispatch needs its no-restore hypothesis. | `sound_is_protocol`, `sound_star`: under the sound rules the weakened relation is the protocol. The bad runs are listed under [Counterexamples](#counterexamples). |
| `Hub.Effect.System` | One guard per physical key, sharing nothing; a step of the system is a step of one key. An unknown outcome is local to its key. | `System.other_key_untouched`, `System.other_key_unblocked`: a step at one key changes no other key's state or what it may do. `System.inv_reach`: every key of a reachable system satisfies the invariant. `System.lift`: a run of one key is a run of the system that touches only that key. |

### Fairness, requests in transit, and accounting

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Effect.Fair` | Settlement as something that happens: the guard's recovery loop and its clock as two weakly fair actions over the shared fairness theory of `Hub.Fair`, a ranking measured in seconds left on the guard's clock, and the settlement deadline as an exact reading of that clock. | `pending_settles`: on every run with a fair recovery loop and a fair clock a pending intent is cleared. `settle_allowed_after`, `settle_refused_before`: settlement of a dispatched intent is allowed exactly when the guard's clock is past the dispatch mark plus the settlement wait. `settle_enabled_by`: on any run an intent still pending when the clock passes that deadline can be settled there. `deadline_after_landing`: at the deadline the request can no longer take effect. `step_keeps_dispatched`, `run_now_monotone`: a pending intent's dispatch mark never changes and the guard's clock never moves backwards. |
| `Hub.Effect.Transit` | Caller requests in transit to the guard as state: a `World` is one key's guard with the requests sent to it, which may be delivered late, more than once, or lost. On delivery the guard consults only its own storage: receipt, then pending intent, then begin. A request is delivered within the delivery bound of being sent, on the guard's clock, or never. | `Timing.standard_valid`: the delivery bound is strictly below the receipt wait for the proposed constants. `arrive_began_iff`: a delivery begins an operation exactly when the guard has no receipt for it, no pending intent, and the request is current. `receive_unchanged`: a delivery that begins nothing changes nothing. `inv_reach`: the guard of every reachable world satisfies the guard's invariant, database restores included. `check_iff`, `replay_star`: the executable check and replay agree with the relation. |
| `Hub.Effect.Retirement` | The receipt-retirement rule proved against requests in transit (namespace `Hub.Effect.Transit`): the invariant `Safe`, whose content is that a request in transit for a released receipt was sent no later than the release, so after the wait it is past its delivery bound. | `retire_waited`: a retirement happens only on a released receipt whose wait has passed. `Safe.reach`: the invariant holds in every world reached without a database restore. `Transit.dispatched_once`: without a database restore every operation is dispatched at most once, whatever is delayed, duplicated, or delivered late. `retired_never_arrives`: once an operation that ran has neither a pending intent nor a receipt, no request for it can be delivered. `late_arrival_replays`: a request delivered while the receipt is held changes nothing at the guard. `late_request_dies`: under the protocol the late copy of the counterexample's schedule is refused as expired. |
| `Hub.Effect.Accounting` | Outcomes that are applied more than once: the recorded outcome names the guard's attempt (`Posting`), and upstream applies a posting by attempt number, as one compare-and-swap on the operation's charge row (`post`); metering of provider effects is keyed by attempt (`note`). | `rerun_attempt_greater`: an operation begun later at the same key, after any steps including a restore and retirements, has a strictly greater attempt number. `post_twice`, `redelivery_changes_nothing`, `redelivery_keeps_total`: a posting applied again changes neither the ledger nor a total. `post_comm`: postings commute. `rerun_charged_once`: after a first and a second run applied in any order and number, to a ledger restored from before or after the first, the operation is charged the second run's amount. `note_twice`, `noted_nodup`: the effect log holds each attempt once. |

## Composition and refinement

The area has no single machine over all of its state. `Hub.Effect.Guard` is
the base machine for one key, and two modules extend it, each with a theorem
that carries the base machine's results over. `Hub.Effect.System` is the
product of the per-key guards. `Hub.Effect.Transit` is one key's guard
together with the caller requests in transit to it; every guard event except
begin is embedded unchanged, and begin happens only by delivery. The many-key
system is not restated over worlds with requests in transit; keys share
nothing, so the lift is the one `System.lift` gives.

`Hub.Store` is joined to the guard by construction: the guard's land event
writes the object a PUT of `Hub.Store` would, and the serialization that
`split_delete_serialized` takes as a hypothesis is what `one_at_a_time`
proves of the guard. No theorem states that join as a refinement.

| Theorem | Module | Statement |
| --- | --- | --- |
| `System.lift` | `Hub.Effect.System` | A run of one key's guard is a run of the system that leaves every other key as it was. |
| `System.inv_reach` | `Hub.Effect.System` | Every key of a reachable system satisfies the one-key invariant. |
| `guardAllowed_sound`, `inv_step`, `inv_reach` | `Hub.Effect.Transit` | A guard event allowed in a world is allowed by the guard; each step of a world keeps the guard's invariant; so every key-safety theorem of `Hub.Effect.Invariant` holds with requests in transit. |
| `sound_is_protocol` | `Hub.Effect.Counterexample` | The rule-indexed relation the counterexamples use, taken at the sound rules, is exactly the guard's protocol. |
| `sound_is_protocol` | `Hub.Effect.Transit` | The same for the rule-indexed relation over worlds. |

## Exits

| Theorem | Module | Statement |
| --- | --- | --- |
| `fence_ends` | `Hub.Effect.Invariant` | Exit. From every state, reachable or not, a state with no pending intent is reached by advancing the guard's clock and settling; no reply, operator, or other key is needed. |
| `fence_ends_quiet` | `Hub.Effect.Invariant` | Exit. From every reachable state the key reaches rest: no intent pending and no request in flight that can take effect. |
| `System.fence_ends` | `Hub.Effect.System` | Exit. Every key can clear its pending intent by its own steps while every other key stays as it is. |
| `fence_ends_fairly` | `Hub.Effect.Fair` | Exit. The same reachability exit as `fence_ends`, derived from the ranking that proves the fair exit. |
| `pending_settles` | `Hub.Effect.Fair` | Fair. On every run on which the recovery loop and the clock are weakly fair, a key with a pending intent reaches a state with none, whatever else is interleaved: landings, losses, crashes, replays, retirements, database restores. It holds from every state. |
| `settle_allowed_after`, `settle_refused_before` | `Hub.Effect.Fair` | Timed. Settlement of an intent dispatched at guard time `sent` is refused while the guard's clock reads at most `sent` plus the settlement wait and allowed from the next second on. |
| `settle_enabled_by` | `Hub.Effect.Fair` | Timed. On any run, an intent dispatched at `sent` that is still pending at a position where the guard's clock reads more than `sent` plus the settlement wait may be settled there, and settling clears it. An unknown outcome lasts the settlement wait on the guard's clock plus the recovery loop's own delay. |
| `deadline_after_landing`, `standard_settles_within` | `Hub.Effect.Fair` | Timed. Under valid timing the deadline is past the last instant the request can take effect; for the proposed constants the wait is 900 seconds against a 600 second platform bound. |
| `retired_never_arrives` | `Hub.Effect.Retirement` | Timed. After a retirement, which waits the receipt wait from the release, every request for the operation still in transit is past its delivery bound and cannot be delivered. |

## Counterexamples

| Theorem | Module | Statement |
| --- | --- | --- |
| `read_then_delete_removes_replacement` | `Hub.Store` | HEAD, then a writer's identical re-upload, then an unconditional DELETE: the delete removes an upload nobody reviewed. |
| `split_delete_unserialized` | `Hub.Store` | Read-compare-delete with a writer between the read and the delete removes an object a conditional delete refuses to remove. |
| `positiveProbe_accepts_ignored` | `Hub.Store` | A probe without the negative case accepts a provider that ignores the delete condition. |
| `unbounded_latency_overwrites` | `Hub.Effect.Counterexample` | The platform bound on late arrival dropped: the guard waits, reads the provider, correctly finds nothing, and settles; the old PUT then lands over its successor. No wait is sound without the bound. |
| `early_settle_deletes_successor` | `Hub.Effect.Counterexample` | Settlement from one HEAD before the wait: the old DELETE, still in flight, removes the next upload. |
| `fence_expiry_overwrites` | `Hub.Effect.Counterexample` | The pending intent treated as a lease and cleared on expiry without reading the provider: the old PUT overwrites its successor. |
| `fence_expiry_forgets` | `Hub.Effect.Counterexample` | The same weakening when the request had taken effect: the key holds an object no incarnation names. |
| `early_retire_repeats` | `Hub.Effect.Counterexample` | A receipt retired before the caller released it: the retry is taken for a new operation and sent to the provider a second time. |
| `restore_repeats_retired` | `Hub.Effect.Counterexample` | The protocol itself, with a database restore: an operation whose receipt was retired runs again as a second guarded operation with its own attempt number, and the invariant holds throughout. This is why at-most-once dispatch excludes restores. |
| `unwaited_retire_repeats` | `Hub.Effect.Retirement` | The release kept and only the wait dropped: a copy of the request already in transit and within its bound arrives after the retirement, and the operation is dispatched and lands twice although the caller's record was terminal. |
| `additive_double_charges` | `Hub.Effect.Accounting` | A ledger that adds every posting it is handed charges a replayed receipt twice. |
| `byOperation_misses_rerun` | `Hub.Effect.Accounting` | A ledger keyed by the operation alone keeps the first run's amount after a second run stored something else, and counts one provider effect where there were two. |
