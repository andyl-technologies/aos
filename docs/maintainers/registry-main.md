# `andyl/main` registry runbook

> **Not yet operable.** `andyl/main` is closed and holds no releases until the
> launch gates in [`canonical-releases.md`](canonical-releases.md) close and a
> maintainer records go-live approval. Use
> [`registry-experimental.md`](registry-experimental.md) for real releases
> until then.

`andyl/main` is the supported release registry with separate hardware-backed
keys, multi-party threshold signing ([`registry-key-management.md`](registry-key-management.md);
GCP/AWS signer integration remains separate work), and all three channels
(`edge`, `candidate`, `stable`). Experimental releases and roots never promote
into `andyl/main`; pipeline changes are rehearsed in `andyl/experimental`
first. Follow the shared [qualification contract](qualification.md) and
[release checklist](release-checklist.md).

**Preconditions before any mutation:** clean protected source + contributor
authorization; one immutable Hub installer promoted staging → production;
verified backup and recovery point; fresh, binding-matched fitness attestations
via `aos maintain release fitness status` (`smoke` requires none); main-only
and single-surface credentials loaded; base commit/generation, surface IDs,
roster, operator, and UTC window recorded.

## Inspect live state

Run before and after every mutation (against `https://aos.staging.andyl.org`
first, then `https://aos.andyl.org`; for a
[static surface](release-static-surfaces.md#static-surfaces), read
`.aos-surface`, registry head, and generation records from the read-back
origin):

```sh
aos hub registry show --hub https://aos.andyl.org andyl/main
aos hub registry releases --hub https://aos.andyl.org andyl/main
aos hub registry cache-stack show --hub https://aos.andyl.org andyl/main
aos hub registry cache-stack validate --hub https://aos.andyl.org andyl/main
aos hub registry mirror show --hub https://aos.andyl.org andyl/main
```

Include configured mirrors and cache stacks ([registry hosting](../users/registry/hosting.md))
in backup and recovery inventories.

## Bootstrap and channels

- **First bootstrap:** Create a fresh `andyl` authoring clone and separate
  role authorities (never reuse experimental keys or history). Create empty
  public Hub topology rows via `aos hub registry create plan/apply` (staging
  first, then production), plan with `aos maintain release new --first-release
  --source-registry <clone>`, and install the base with threshold-signed
  intents via
  [step bootstrap](release-step-commands.md#bootstrap-the-first-registry-base)
  (staging first, then production).
- **Destinations & cadence:** Six destinations (`staging/{edge,candidate,stable}`
  at `build`, `production/edge` at `smoke`, `production/candidate` at
  `functional`, `production/stable` at `soak`; see
  [qualification profiles](qualification.md#profiles)):
  - `edge` (`-dev.YYYYMMDD.N`): cut on changed business days, A2 automated
    evidence, baked warning, no support promise; may share a `release/<version>`
    source tag with `andyl/experimental` on the same protected commit.
  - `candidate` (`-rc.N`): weekly integration releases.
  - `stable` (`YYYY.M.P`): new plan whose single signed bundle publishes to
    `production/candidate` first and then advances into `production/stable`
    (never a rebuild, retagged `-rc.N`, or cross-registry move); requires a
    complete image matrix and corresponding source.
- **Routine package updates:** Land source PRs via
  [Upgrade packages with `aos maintain`](package-upgrades.md).
- **Emergency releases:** A `production/stable` release with a signed
  [profile override](qualification.md#profile-overrides) from a reviewed
  `<prefix>hotfix-*` branch reachable from `master`
  ([plan an emergency override](release-commands.md#plan-an-emergency-override)).
  Relaxes only soak (`>= 1` day) and rings (ending at 256); all reviews,
  fitness, complete matrix, transaction review, and integrity gates remain
  mandatory.

## Keys, rollback, recovery, and removal

- **Rotation:** Rotate registry keys via signed APR overlap + survivor-vouched
  retirement and mirror the complete overlap set on Hub via exact-version
  `aos hub registry update plan/apply` (staging first, then production; remove
  the old key only after clean clients learn the survivor). Other roles use
  their own threshold procedures. `andyl/main`'s out-of-band root is **not**
  disposable — unplanned root replacement is a security incident and migration,
  never an epoch reset.
- **Config updates:** `--visibility`, `--crawl-policy`, and `llms.txt` use
  staging-first exact-version `registry update plan/apply` and never implicitly
  change keys, mirrors, cache stacks, releases, or channels.
- **Rollback & recovery:** Never overwrite immutable release bytes; fix forward
  with a new release and signed CAS channel operations. For Hub state loss,
  restore into an isolated instance per
  [`aos-hub-backup-recovery.md`](aos-hub-backup-recovery.md) before changing
  production routing.
- **Retirement:** Deleting `andyl/main`, keys, source, evidence, or backups
  requires a separately reviewed retirement plan with closed retention and
  migration gates before running exact-version `aos hub registry delete
  plan/apply`; deleting the Hub row never authorizes deleting object backups,
  keys, or evidence.
