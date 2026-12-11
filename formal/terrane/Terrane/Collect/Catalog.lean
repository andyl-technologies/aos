import Terrane.Collect.Catalog.State
import Terrane.Collect.Catalog.Safety
import Terrane.Collect.Catalog.AntiResurrection

/-!
# Unified Multi-Domain Catalog Garbage Collection

Re-exports the modular catalog GC specification:
* `Terrane.Collect.Catalog.State`: timing, domain-scoped pack visibility,
  immutable stored objects, events, guards (`CatalogAllowedWith`/`CatalogAllowed`),
  and deterministic transition function (`catalogApply`/`CatalogStep`).
* `Terrane.Collect.Catalog.Safety`: inductive safety invariant (`CatalogInv`),
  preservation across all events, multi-domain isolation, zombie compactor
  fencing, quarantined-WAL reclamation, and two-phase metadata GC (`tombstoneMeta`,
  `restoreMeta`, `deleteMeta`).
* `Terrane.Collect.Catalog.AntiResurrection`: unconditional multi-step two-phase
  recall anti-resurrection (`VariantAccounted`), global recall freshness bounds,
  DR restore lease fencing, retention eviction bridge, and `Format.Records`
  takeover / tombstone time bridges.
-/
