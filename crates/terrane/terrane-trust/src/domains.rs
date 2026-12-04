//! Disclosure domain isolation, reachability resolution, folding, and
//! non-interfering observation (`Terrane.Domains`).
//!
//! A store is partitioned into [`Domain::Public`] and isolated
//! [`Domain::Private`] shelves. A tree in domain `d` may reference only objects
//! held by `d` or by `public`, and every query is answered after masking out
//! all domains outside the caller's readable set.

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;
use terrane_format::domain::Domain;

/// Contents held by a single disclosure domain (`Terrane.Domains.Shelf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shelf<D = Digest> {
    /// Packs belonging to this domain: `(pack_id, member_ids)`.
    pub packs: Vec<(D, Vec<D>)>,
    /// Refs belonging to this domain: `(ref_path, commit_id)`, each name at most once.
    pub refs: Vec<(Vec<Vec<u8>>, D)>,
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
            refs: Vec::new(),
        }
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

    /// Returns the commit named by ref `name`, if present
    /// (`Terrane.Domains.Shelf.ref`).
    #[must_use]
    pub fn ref_target(&self, name: &[Vec<u8>]) -> Option<&D> {
        self.refs
            .iter()
            .find(|(ref_name, _)| ref_name.as_slice() == name)
            .map(|(_, commit)| commit)
    }
}

/// Multi-domain object and ref store (`Terrane.Domains.Store`).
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

    /// Returns whether an object `x` is visible to trees in `domain`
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

    /// Returns a copy of this store after setting `name` in `domain` to `commit`
    /// (`Terrane.Domains.Store.setRef`).
    #[must_use]
    pub fn set_ref(&self, domain: Domain, name: Vec<Vec<u8>>, commit: D) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf.refs.retain(|(existing, _)| existing != &name);
        shelf.refs.insert(0, (name, commit));
        self.update(domain, shelf)
    }

    /// Returns a copy of this store after deleting `name` from `domain`
    /// (`Terrane.Domains.Store.deleteRef`).
    #[must_use]
    pub fn delete_ref(&self, domain: Domain, name: &[Vec<u8>]) -> Self {
        let mut shelf = self.shelf(&domain);
        shelf
            .refs
            .retain(|(existing, _)| existing.as_slice() != name);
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

    /// Applies a planned fold into `target` (`Terrane.Domains.Store.fold`):
    /// uploads `pack` with `members` to `target` and sets `name` to `commit`.
    #[must_use]
    pub fn fold(
        &self,
        target: Domain,
        name: Vec<Vec<u8>>,
        commit: D,
        pack: D,
        members: Vec<D>,
    ) -> Self {
        self.add_pack(target.clone(), pack, members)
            .set_ref(target, name, commit)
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
    /// Folds `commit` from `source` into `target` (`Terrane.Domains.Store.foldFrom`).
    ///
    /// Returns `None` if `source` cannot resolve every object reachable from
    /// `commit`; otherwise copies the objects `target` lacks as `pack` and sets
    /// `target`'s ref `name` to `commit`.
    #[must_use]
    pub fn fold_from<C>(
        &self,
        children: C,
        source: &Domain,
        target: Domain,
        name: Vec<Vec<u8>>,
        commit: D,
        pack: D,
    ) -> Option<Self>
    where
        C: Fn(&D) -> Vec<D>,
    {
        if !resolves(&children, |id| self.visible(source, id), &commit) {
            return None;
        }
        let members = fold_members(&children, self, &target, &commit);
        Some(self.fold(target, name, commit, pack, members))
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
    /// Current commit target of ref `name` in `domain`.
    Ref {
        /// Target domain.
        domain: Domain,
        /// Ref path components.
        name: Vec<Vec<u8>>,
    },
    /// Refs in `domain` whose paths start with `prefix`.
    Refs {
        /// Target domain.
        domain: Domain,
        /// Whole-component ref prefix.
        prefix: Vec<Vec<u8>>,
    },
    /// Closure check for publishing `commit` into `domain`.
    Publish {
        /// Target domain.
        domain: Domain,
        /// Candidate commit identifier.
        commit: D,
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
            | Self::Ref { domain, .. }
            | Self::Refs { domain, .. }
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
    /// Commit ID for [`Query::Ref`], or `None` when absent.
    Commit(Option<D>),
    /// Matching `(ref_path, commit_id)` rows for [`Query::Refs`].
    Names(Vec<(Vec<Vec<u8>>, D)>),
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
        Query::Ref { domain, name } => {
            let commit = store
                .get_shelf(domain)
                .and_then(|s| s.ref_target(name))
                .cloned();
            Answer::Commit(commit)
        }
        Query::Refs { domain, prefix } => {
            let rows = store
                .get_shelf(domain)
                .map(|s| {
                    s.refs
                        .iter()
                        .filter(|(name, _)| name.starts_with(prefix.as_slice()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            Answer::Names(rows)
        }
        Query::Publish { domain, commit } => {
            let ok = resolves(children, |id| store.visible(domain, id), commit);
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
        Query::Publish { domain, commit } => {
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
                commit,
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
            commit: 3,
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

        // Multi-ID Query::Has answers accurately for readable and unreadable domains.
        let has_pub = Query::Has {
            domain: Domain::Public,
            ids: vec![1, 2, 3, 4],
        };
        assert_eq!(
            observe(children, &[Domain::Public], &store, &has_pub),
            Answer::Bits(vec![true, true, false, false])
        );
        assert_eq!(
            observe(children, std::slice::from_ref(&priv_a), &store, &has_pub),
            Answer::Bits(vec![false, false, false, false])
        );
    }
}
