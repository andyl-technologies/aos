import Hub.Oci.RunRules

/-!
# A second push of the same content finishes and is charged once

A client that pushes a digest the registry already has does not write the
canonical object again: its claim finds the row, and its `finish` links to
it and releases the bytes it reserved. For that `finish` the session must
record that the canonical object exists (`Hub.Oci.Upload.State.canonical`),
and in the session joined to the registry the only step that records it was
the landing of the session's own write request, which a session that does
not own the claim never sends. So a deduplicated `finish` could not be
taken in the composite at all: the second pusher could only cancel or
expire.

The joined machine now lets a session that does not own the claim take
`materialize` when the row of its digest exists: the canonical object is
the one already written, the step carries no registry statement, and
nothing is sent (`Hub.Oci.Refine.Upload.emit`, `extra`). The session
protocol itself (`Hub.Oci.Upload`) is unchanged.

This module replays the scenario on the executable composite.

## Theorems

* `second_push_finishes`: both pushes of one digest return success, the
  blob is catalogued once, use is the blob's size, the first reservation is
  committed and the second released.
-/

namespace Hub.Oci.Registry

/-- A first push of digest 7 (eight bytes), then a second session uploads
the same eight bytes, finds the digest catalogued when it claims, records
the canonical object as written, and finishes deduplicated. -/
def secondPushSchedule : List Label :=
  pushSchedule ++
    [.open_ 2 7 0 [] 3600, .session 1 .intend 5, .session 1 (.land 0) 5,
      .session 1 (.record 0) 5, .session 1 (.append 0 0 8) 5, .session 1 (.claim 6 0) 6,
      .session 1 .materialize 6, .session 1 (.finish 1 6 true) 6]

/-- **A second push of the same content finishes and is charged once.**
Every step is accepted; both sessions are `complete`; use is eight bytes;
the first session's reservation is committed and the second's is released;
and the object is stored once. -/
theorem second_push_finishes :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) secondPushSchedule
    run.1.all id = true ∧
      run.2.core.sessions.map (fun a => a.up.phase) = [.complete, .complete] ∧
      run.2.core.quota.ledger.used = 8 ∧
      run.2.core.quota.ledger.rows.map (fun r => (r.digest, r.phase)) =
        [(7, .committed), (7, .released)] ∧
      (run.2.core.wire.reg.store 0 7).isSome = true := by
  decide

end Hub.Oci.Registry
