import Crucible.Workload

/-!
# `spatial-pacing-oracle`

Drop-in `crucible.formal-oracle.v1` workload oracle compiled from
`Crucible.Workload.SpatialPacing.spec` via `Crucible.Workload.serveMain`.
-/

def main (args : List String) : IO UInt32 :=
  Crucible.Workload.serveMain
    Crucible.Workload.SpatialPacing.spec
    Crucible.Workload.SpatialPacing.stateJson
    args
    (resetState := Crucible.Workload.SpatialPacing.initFromJson)
    (guidance? := some Crucible.Workload.SpatialPacing.guidance)
