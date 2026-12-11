//! Disclosure domain isolation, reachability resolution, folding, and
//! non-interfering observation (`Terrane.Domains`).
//!
//! A store is partitioned into [`Domain::Public`] and isolated
//! [`Domain::Private`] shelves. A catalog root in domain `d` may reference only
//! objects held by `d` or by `public`, and every query is answered after
//! masking out all domains outside the caller's readable set.

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;
use terrane_format::domain::Domain;

/// A catalog root entry `(ns, key, target)` held in a domain's L1 manifests or
/// L0 uncompacted WAL segments (`Terrane.Domains.CatalogRoot`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CatalogRoot<D = Digest> {
    /// Catalog namespace (e.g., `b"refs"`, `b"nix"`, `b"oci"`, `b"reapi-ac"`, `b"jobs"`).
    pub ns: Vec<u8>,
    /// Key within the namespace.
    pub key: Vec<u8>,
    /// Target content or commit digest referenced by this catalog entry.
    pub target: D,
}

/// Contents held by a single disclosure domain (`Terrane.Domains.Shelf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shelf<D = Digest> {
    /// Packs belonging to this domain: `(pack_id, member_ids)`.
    pub packs: Vec<(D, Vec<D>)>,
    /// L1 compacted manifest catalog roots.
    pub manifests: Vec<CatalogRoot<D>>,
    /// L0 uncompacted WAL segment catalog roots.
    pub wals: Vec<CatalogRoot<D>>,
}

impl<D> Default for Shelf<D> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<D> Shelf<D> {
    /// Returns an empty domain shelf (`Terrane.Domains.Shelf.empty`).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            packs: Vec::new(),
            manifests: Vec::new(),
            wals: Vec::new(),
        }
    }
}

impl<D: Clone> Shelf<D> {
    /// Returns all catalog roots of this domain: L1 manifest roots followed by
    /// L0 WAL roots (`Terrane.Domains.Shelf.roots`).
    #[must_use]
    pub fn roots(&self) -> Vec<CatalogRoot<D>> {
        let mut out = Vec::with_capacity(self.manifests.len() + self.wals.len());
        out.extend(self.manifests.iter().cloned());
        out.extend(self.wals.iter().cloned());
        out
    }

    /// Returns all catalog targets matching `(ns, key)` across L1 manifests and
    /// L0 WALs (`Terrane.Domains.Shelf.catalog`).
    #[must_use]
    pub fn catalog(&self, ns: &[u8], key: &[u8]) -> Vec<D> {
        self.manifests
            .iter()
            .chain(self.wals.iter())
            .filter(|root| root.ns.as_slice() == ns && root.key.as_slice() == key)
            .map(|root| root.target.clone())
            .collect()
    }

    /// Returns all catalog `(key, target)` entries in `ns` whose key starts
    /// with `prefix` (`Terrane.Domains.Shelf.catalogPrefix`).
    #[must_use]
    pub fn catalog_prefix(&self, ns: &[u8], prefix: &[u8]) -> Vec<(Vec<u8>, D)> {
        self.manifests
            .iter()
            .chain(self.wals.iter())
            .filter(|root| root.ns.as_slice() == ns && root.key.starts_with(prefix))
            .map(|root| (root.key.clone(), root.target.clone()))
            .collect()
    }
}

impl<D: PartialEq> Shelf<D> {
    /// Returns whether any pack in this shelf lists object `x`
    /// (`Terrane.Domains.Shelf.holds`).
    #[must_use]
    pub fn holds(&self, x: &D) -> bool {
        self.packs.iter().any(|(_, members)| members.contains(x))
    }

    /// Returns the member list of `pack` in this shelf, if present
    /// (`Terrane.Domains.Shelf.index`).
    #[must_use]
    pub fn index(&self, pack: &D) -> Option<&[D]> {
        self.packs
            .iter()
            .find(|(id, _)| id == pack)
            .map(|(_, members)| members.as_slice())
    }
}

/// Multi-domain object and catalog store (`Terrane.Domains.Store`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainStore<D = Digest> {
    shelves: BTreeMap<Domain, Shelf<D>>,
}

impl<D> Default for DomainStore<D> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<D> DomainStore<D> {
    /// Returns an empty store (`Terrane.Domains.Store.empty`).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            shelves: BTreeMap::new(),
        }
    }

    /// Inserts or replaces the shelf for `domain`.
    pub fn insert_shelf(&mut self, domain: Domain, shelf: Shelf<D>) {
        self.shelves.insert(domain, shelf);
    }

    /// Returns a reference to `domain`'s shelf, if stored.
    #[must_use]
    pub fn get_shelf(&self, domain: &Domain) -> Option<&Shelf<D>> {
        self.shelves.get(domain)
    }
}

impl<D: Clone + PartialEq> DomainStore<D> {
    /// Returns `domain`'s shelf, or an empty shelf if absent.
    #[must_use]
    pub fn shelf(&self, domain: &Domain) -> Shelf<D> {
        self.shelves
            .get(domain)
            .cloned()
            .unwrap_or_else(Shelf::empty)
    }

    /// Returns whether an object `x` is visible to catalog roots in `domain`
    /// (`Terrane.Domains.Store.visible`): held by `domain` or by `public`.
    #[must_use]
    pub fn visible(&self, domain: &Domain, x: &D) -> bool {
        self.shelves.get(domain).is_some_and(|s| s.holds(x))
            || self
                .shelves
                .get(&Domain::Public)
                .is_some_and(|s| s.holds(x))
    }

    /// Returns a copy of this store with `domain` replaced by `shelf`
    /// (`Terrane.Domains.Store.update`).
    #[must_use]
    pub fn update(&self, domain: Domain, shelf: Shelf<D>) -> Self {
        let mut next = self.clone();
        next.shelves.insert(domain, shelf);
        next
    }

    /// Returns a copy of this store after uploading `pack` with `members` to `domain`
    /// (`Terrane.Domains.Store.addPack`).
    #[must_use]
    pub fn add_pack(&self, domain: Domain, pack: D, members: Vec<D>) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf.packs.insert(0, (pack, members));
        self.update(domain, shelf)
    }

    /// Returns a copy of this store after removing `pack` from `domain`
    /// (`Terrane.Domains.Store.removePack`).
    #[must_use]
    pub fn remove_pack(&self, domain: Domain, pack: &D) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf.packs.retain(|(id, _)| id != pack);
        self.update(domain, shelf)
    }

    /// Returns a copy of this store after appending WAL catalog root `root` to `domain`
    /// (`Terrane.Domains.Store.appendWal`).
    #[must_use]
    pub fn append_wal(&self, domain: Domain, root: CatalogRoot<D>) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf.wals.insert(0, root);
        self.update(domain, shelf)
    }

    /// Returns a copy of this store after compaction replaces `domain`'s L1
    /// `manifests` and remaining uncompacted `wals`
    /// (`Terrane.Domains.Store.compact`).
    #[must_use]
    pub fn compact(
        &self,
        domain: Domain,
        manifests: Vec<CatalogRoot<D>>,
        wals: Vec<CatalogRoot<D>>,
    ) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf.manifests = manifests;
        shelf.wals = wals;
        self.update(domain, shelf)
    }

    /// Returns the store as a caller with `readable` domains may see it
    /// (`Terrane.Domains.Store.masked`): every domain outside `readable` is
    /// replaced by [`Shelf::empty`].
    #[must_use]
    pub fn masked(&self, readable: &[Domain]) -> Self {
        let mut out = Self::empty();
        for domain in readable {
            if let Some(shelf) = self.shelves.get(domain) {
                out.shelves.insert(domain.clone(), shelf.clone());
            }
        }
        out
    }

    /// Applies a planned fold/promotion into `target` (`Terrane.Domains.Store.fold`):
    /// when `members` is non-empty, uploads `pack` with `members` and appends
    /// WAL catalog root `root`; when `members` is empty, skips pack upload so
    /// no empty pack is ever emitted.
    #[must_use]
    pub fn fold(&self, target: Domain, root: CatalogRoot<D>, pack: D, members: Vec<D>) -> Self {
        if members.is_empty() {
            self.append_wal(target, root)
        } else {
            self.add_pack(target.clone(), pack, members)
                .append_wal(target, root)
        }
    }
}

/// Returns whether every object reachable from `root` satisfies `held`, in
/// O(V + E) time using a visited set (`Terrane.Domains.resolves`).
#[must_use]
pub fn resolves<D, C, H>(children: C, held: H, root: &D) -> bool
where
    D: Clone + Ord,
    C: Fn(&D) -> Vec<D>,
    H: Fn(&D) -> bool,
{
    let mut visited = BTreeSet::new();
    let mut stack = vec![root.clone()];

    while let Some(current) = stack.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        if !held(&current) {
            return false;
        }
        for child in children(&current) {
            if !visited.contains(&child) {
                stack.push(child);
            }
        }
    }

    true
}

/// Returns every object reachable from `root`, deduplicated in depth-first
/// preorder of first visit, in O(V + E) time (`Terrane.Domains.closure`).
#[must_use]
pub fn closure<D, C>(children: C, root: &D) -> Vec<D>
where
    D: Clone + Ord,
    C: Fn(&D) -> Vec<D>,
{
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut stack = vec![root.clone()];

    while let Some(current) = stack.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        let next = children(&current);
        order.push(current);
        for child in next.into_iter().rev() {
            if !visited.contains(&child) {
                stack.push(child);
            }
        }
    }

    order
}

/// Computes the exact set of objects a fold must copy into `target`
/// (`Terrane.Domains.foldMembers`): objects reachable from `commit` that
/// `target` cannot already see, in depth-first preorder without duplicates.
#[must_use]
pub fn fold_members<D, C>(
    children: C,
    store: &DomainStore<D>,
    target: &Domain,
    commit: &D,
) -> Vec<D>
where
    D: Clone + Ord,
    C: Fn(&D) -> Vec<D>,
{
    closure(children, commit)
        .into_iter()
        .filter(|id| !store.visible(target, id))
        .collect()
}

impl<D: Clone + Ord> DomainStore<D> {
    /// Folds `root` from `source` into `target` (`Terrane.Domains.Store.foldFrom`).
    ///
    /// Returns `None` if `source` cannot resolve every object reachable from
    /// `root.target`; otherwise copies the objects `target` lacks as `pack`
    /// (skipping pack upload if empty) and appends `root` to `target`'s WAL.
    #[must_use]
    pub fn fold_from<C>(
        &self,
        children: C,
        source: &Domain,
        target: Domain,
        root: CatalogRoot<D>,
        pack: D,
    ) -> Option<Self>
    where
        C: Fn(&D) -> Vec<D>,
    {
        if !resolves(&children, |id| self.visible(source, id), &root.target) {
            return None;
        }
        let members = fold_members(&children, self, &target, &root.target);
        Some(self.fold(target, root, pack, members))
    }
}

/// A query a caller poses about one domain (`Terrane.Domains.Query`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query<D = Digest> {
    /// Which of `ids` does `domain` hold?
    Has {
        /// Target domain.
        domain: Domain,
        /// Object identifiers to probe.
        ids: Vec<D>,
    },
    /// Member list of `pack` in `domain`.
    Index {
        /// Target domain.
        domain: Domain,
        /// Pack identifier.
        pack: D,
    },
    /// Presign capability check for `pack` in `domain`.
    Presign {
        /// Target domain.
        domain: Domain,
        /// Pack identifier.
        pack: D,
    },
    /// Catalog point lookup for `(ns, key)` in `domain`.
    Catalog {
        /// Target domain.
        domain: Domain,
        /// Catalog namespace.
        ns: Vec<u8>,
        /// Key within the namespace.
        key: Vec<u8>,
    },
    /// Catalog prefix scan in `domain` for `ns` keys beginning with `prefix`.
    CatalogPrefix {
        /// Target domain.
        domain: Domain,
        /// Catalog namespace.
        ns: Vec<u8>,
        /// Key byte prefix.
        prefix: Vec<u8>,
    },
    /// Closure check for publishing `target` into `domain`.
    Publish {
        /// Target domain.
        domain: Domain,
        /// Candidate target object identifier.
        target: D,
    },
}

impl<D> Query<D> {
    /// Returns the domain named by this query (`Terrane.Domains.Query.domain`).
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::Has { domain, .. }
            | Self::Index { domain, .. }
            | Self::Presign { domain, .. }
            | Self::Catalog { domain, .. }
            | Self::CatalogPrefix { domain, .. }
            | Self::Publish { domain, .. } => domain,
        }
    }
}

/// Answer returned by [`observe`] (`Terrane.Domains.Answer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<D = Digest> {
    /// Presence bitmap for a [`Query::Has`] query.
    Bits(Vec<bool>),
    /// Pack members for a [`Query::Index`] query, or `None` when absent.
    Members(Option<Vec<D>>),
    /// Presign target `(domain, pack)` for [`Query::Presign`], or `None` when absent.
    Url(Option<(Domain, D)>),
    /// Matching catalog targets for a [`Query::Catalog`] point lookup.
    Targets(Vec<D>),
    /// Matching `(key, target)` rows for a [`Query::CatalogPrefix`] scan.
    Entries(Vec<(Vec<u8>, D)>),
    /// Closure check verdict for [`Query::Publish`].
    Accepted(bool),
}

/// Evaluates `query` directly against `store` without masking (`Terrane.Domains.answer`).
#[must_use]
pub fn answer<D, C>(children: C, store: &DomainStore<D>, query: &Query<D>) -> Answer<D>
where
    D: Clone + Ord,
    C: Fn(&D) -> Vec<D>,
{
    match query {
        Query::Has { domain, ids } => {
            let bits = match store.get_shelf(domain) {
                Some(shelf) if ids.len() > 1 => {
                    let held: BTreeSet<&D> = shelf
                        .packs
                        .iter()
                        .flat_map(|(_, members)| members.iter())
                        .collect();
                    ids.iter().map(|id| held.contains(id)).collect()
                }
                Some(shelf) => ids.iter().map(|id| shelf.holds(id)).collect(),
                None => vec![false; ids.len()],
            };
            Answer::Bits(bits)
        }
        Query::Index { domain, pack } => {
            let members = store
                .get_shelf(domain)
                .and_then(|s| s.index(pack))
                .map(<[D]>::to_vec);
            Answer::Members(members)
        }
        Query::Presign { domain, pack } => {
            let target = store
                .get_shelf(domain)
                .and_then(|s| s.index(pack))
                .map(|_| (domain.clone(), pack.clone()));
            Answer::Url(target)
        }
        Query::Catalog { domain, ns, key } => {
            let targets = store
                .get_shelf(domain)
                .map(|s| s.catalog(ns, key))
                .unwrap_or_default();
            Answer::Targets(targets)
        }
        Query::CatalogPrefix { domain, ns, prefix } => {
            let entries = store
                .get_shelf(domain)
                .map(|s| s.catalog_prefix(ns, prefix))
                .unwrap_or_default();
            Answer::Entries(entries)
        }
        Query::Publish { domain, target } => {
            let ok = resolves(children, |id| store.visible(domain, id), target);
            Answer::Accepted(ok)
        }
    }
}

/// Evaluates `query` as observed by a caller with `readable` domains
/// (`Terrane.Domains.observe`).
///
/// Queries targeting an unreadable domain are answered against [`DomainStore::empty`];
/// queries targeting a readable domain produce the exact same result as answering
/// against `store.masked(readable)` without deep-cloning the store.
#[must_use]
pub fn observe<D, C>(
    children: C,
    readable: &[Domain],
    store: &DomainStore<D>,
    query: &Query<D>,
) -> Answer<D>
where
    D: Clone + Ord,
    C: Fn(&D) -> Vec<D>,
{
    if !readable.contains(query.domain()) {
        let empty = DomainStore::empty();
        return answer(children, &empty, query);
    }

    match query {
        Query::Publish { domain, target } => {
            let public_readable = readable.contains(&Domain::Public);
            let ok = resolves(
                children,
                |id| {
                    store.get_shelf(domain).is_some_and(|s| s.holds(id))
                        || (public_readable
                            && store
                                .get_shelf(&Domain::Public)
                                .is_some_and(|s| s.holds(id)))
                },
                target,
            );
            Answer::Accepted(ok)
        }
        // All other query variants inspect only `query.domain()`, which we
        // already verified is in `readable`.
        _ => answer(children, store, query),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_matches_masked_answer_without_cloning() {
        let priv_a = Domain::Private(b"alpha".to_vec());
        let priv_b = Domain::Private(b"beta".to_vec());

        let store = DomainStore::empty()
            .add_pack(Domain::Public, 100u32, vec![1, 2])
            .add_pack(priv_a.clone(), 200u32, vec![3])
            .add_pack(priv_b.clone(), 300u32, vec![4]);

        let children = |id: &u32| match *id {
            3 => vec![1],
            _ => Vec::new(),
        };

        // Publish in priv_a referencing public object 1 fails if Public is not readable,
        // and succeeds when Public is readable.
        let publish = Query::Publish {
            domain: priv_a.clone(),
            target: 3,
        };
        assert_eq!(
            observe(children, std::slice::from_ref(&priv_a), &store, &publish),
            Answer::Accepted(false)
        );
        assert_eq!(
            observe(
                children,
                &[priv_a.clone(), Domain::Public],
                &store,
                &publish
            ),
            Answer::Accepted(true)
        );

        // Folding with empty members does not emit an empty pack.
        let root = CatalogRoot {
            ns: b"refs".to_vec(),
            key: b"heads/main".to_vec(),
            target: 1,
        };
        let folded = store.fold(priv_a.clone(), root, 999, Vec::new());
        assert_eq!(folded.shelf(&priv_a).packs.len(), 1);
        assert_eq!(
            folded.shelf(&priv_a).catalog(b"refs", b"heads/main"),
            vec![1]
        );
    }
}
