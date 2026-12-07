import Hub.Retention.Order
import Hub.Retention.Text
import Hub.Retention.Semver
import Hub.Retention.Requirement
import Hub.Retention.Selector
import Hub.Retention.Stability
import Hub.Retention.Document
import Hub.Retention.DocumentJson
import Hub.Retention.DocumentInjective

/-!
# Retention: which releases root a cache

The root of the retention kernels. A retention subscription names releases
of a registry with a selector; a refresh evaluates the selector against one
snapshot and records the roots.

* `Hub.Retention.Order`: comparison contracts and stable sorting.
* `Hub.Retention.Text`: text as scalar values, splitting and joining.
* `Hub.Retention.Semver`: SemVer 2.0.0 versions and precedence.
* `Hub.Retention.Requirement`: the comparator grammar and its canonical
  form.
* `Hub.Retention.Selector`: selector terms and their evaluation.
* `Hub.Retention.Stability`: evaluation depends only on the verified,
  complete releases and the channels.
* `Hub.Retention.Document`: the canonical selector document behind the
  selector digest.
* `Hub.Retention.DocumentJson`: the exact JSON text the digest is computed
  over.
* `Hub.Retention.DocumentInjective`: that text determines the document, so
  equal digests mean equal selections under collision resistance alone.

## Theorems

This file states none; each module lists its own.
-/
