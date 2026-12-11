//! Attenuated capability token authorization (`Terrane.Authz`).
//!
//! A [`Token`] is a chain starting with an issuer-signed [`RootBlock`] followed
//! by zero or more holder-signed attenuation [`Link`]s. Every block states its
//! own [`Grant`]s and (for attenuation blocks) [`Caveat`]s. A request is
//! allowed by [`authorize`] if and only if:
//!
//! 1. An issuer key signed the authority block and each subsequent link was
//!    signed by the preceding holder key over `(previous_signature, block)`.
//! 2. The final holder signed the possession preimage over
//!    `(last_signature, request)`.
//! 3. `now < root.expiry`, every block has a grant covering the request, and
//!    every caveat holds.
//!
//! Revocation of compromised tokens is performed exclusively via
//! `RecallTarget::TokenId` rather than mutable per-ref epochs; retired CBOR
//! caveat tag `2` is permanently reserved and rejected on decode.

use terrane_core::base::{Digest, Kind, valid_utf8_name};
use terrane_core::ident::object_id;
use terrane_format::domain::Domain;
use terrane_format::keys::valid_writer_name;

use crate::error::AuthzError;
use crate::pattern::{Pattern, split_components};
use crate::token::Message;

/// Canonical ref namespace component `"wal"` used when authorizing writer WAL
/// appends (`Terrane.Authz.walRefSpace`).
pub const WAL_REF_SPACE: &[u8] = b"wal";

/// Canonical issuer-signed root claim key `"writer_id"` binding a writer token
/// to its WAL inbox (`Terrane.Authz.writerIdClaimKey`).
pub const WRITER_ID_CLAIM_KEY: &[u8] = b"writer_id";

/// Canonical catalog namespace `"refs"` (`Terrane.Authz.refsSpace`).
pub const REFS_SPACE: &[u8] = b"refs";

/// Canonical authorization prefix component `"catalog"` for non-ref catalog
/// namespaces (`Terrane.Authz.catalogSpace`).
pub const CATALOG_SPACE: &[u8] = b"catalog";

/// Canonical ref sub-namespace `"heads"` (`Terrane.Authz.headsSpace`).
pub const HEADS_SPACE: &[u8] = b"heads";

/// Canonical ref sub-namespace `"tags"` (`Terrane.Authz.tagsSpace`).
pub const TAGS_SPACE: &[u8] = b"tags";

/// Canonical ref sub-namespace `"jobs"` (`Terrane.Authz.jobsSpace`).
pub const JOBS_SPACE: &[u8] = b"jobs";

/// Capability verb granted on matching refs (`Terrane.Authz.Verb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verb {
    /// Read the ref and the domain's content objects.
    Read,
    /// Fork a new ref from the commit this ref names.
    Fork,
    /// Create, advance, or delete the ref.
    Commit,
    /// Create the ref once as an immutable tag.
    Tag,
    /// All operations, including provenance recalls and promotions.
    Admin,
}

impl Verb {
    /// All five verbs in canonical order (`Terrane.Authz.Verb.all`).
    pub const ALL: [Self; 5] = [Self::Read, Self::Fork, Self::Commit, Self::Tag, Self::Admin];

    /// Returns whether holding `self` is sufficient for `wanted`
    /// (`Terrane.Authz.Verb.implies`).
    ///
    /// `Admin` implies every verb; `Commit`, `Fork`, and `Tag` each imply
    /// `Read`; every verb implies itself.
    #[must_use]
    pub const fn implies(self, wanted: Self) -> bool {
        matches!(
            (self, wanted),
            (Self::Admin, _)
                | (Self::Commit | Self::Fork | Self::Tag, Self::Read)
                | (Self::Read, Self::Read)
                | (Self::Fork, Self::Fork)
                | (Self::Commit, Self::Commit)
                | (Self::Tag, Self::Tag)
        )
    }
}

/// Returns whether any verb in `verbs` implies `wanted` (`Terrane.Authz.permits`).
#[must_use]
pub fn permits(verbs: &[Verb], wanted: Verb) -> bool {
    verbs.iter().any(|held| held.implies(wanted))
}

/// Returns the upward closure of `verbs` under [`Verb::implies`]
/// (`Terrane.Authz.closure`).
#[must_use]
pub fn verb_closure(verbs: &[Verb]) -> Vec<Verb> {
    Verb::ALL
        .into_iter()
        .filter(|&wanted| permits(verbs, wanted))
        .collect()
}

/// Permission to exercise `verbs` on refs of `domain` matching `pattern`
/// (`Terrane.Authz.Grant`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Disclosure domain covered by this grant.
    pub domain: Domain,
    /// Ref-name pattern covered by this grant.
    pub pattern: Pattern,
    /// Verbs granted.
    pub verbs: Vec<Verb>,
}

impl Grant {
    /// Returns whether this grant covers `request` (`Terrane.Authz.Grant.covers`).
    #[must_use]
    pub fn covers(&self, request: &AuthzRequest) -> bool {
        self.domain == request.domain
            && permits(&self.verbs, request.verb)
            && ref_covered(&self.pattern, request.ref_name.as_deref())
    }
}

/// Returns whether `pattern` covers an optional ref path (`Terrane.Authz.refCovered`).
///
/// Main-store object requests (`None`) are covered by every non-WAL pattern and
/// never by a WAL-scoped pattern (`wal/...`).
#[must_use]
pub fn ref_covered(pattern: &Pattern, ref_name: Option<&[Vec<u8>]>) -> bool {
    match ref_name {
        None => !pattern.is_wal_scoped(),
        Some(name) => pattern.covers(name),
    }
}

/// Restriction added by an attenuation block (`Terrane.Authz.Caveat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caveat {
    /// Clock must be strictly earlier than `time` (`now < time`).
    Before(u64),
    /// Request's ref (when present) must be covered by `pattern`, and main-store
    /// object requests (`None`) require `!pattern.is_wal_scoped()`.
    Ref(Pattern),
    /// Read-selector provenance restriction requiring every `(qualified_key, value)`
    /// pair (`origin.<name>` or `endorsed.<name>`) to be present in the read selector.
    Provenance(Vec<(Vec<u8>, Vec<u8>)>),
}

impl Caveat {
    /// Returns whether this caveat holds at `now` for `request`
    /// (`Terrane.Authz.Caveat.holds`).
    ///
    /// [`Caveat::Provenance`] caveats narrow provenance read selectors via
    /// [`Self::permits_selector`] and do not constrain storage request verbs.
    #[must_use]
    pub fn holds(&self, now: u64, request: &AuthzRequest) -> bool {
        match self {
            Self::Before(time) => now < *time,
            Self::Ref(pattern) => ref_covered(pattern, request.ref_name.as_deref()),
            Self::Provenance(_) => true,
        }
    }

    /// Returns whether this caveat permits a provenance read selector carrying
    /// `selector_labels` (`Terrane.Authz.Caveat.permitsSelector`).
    #[must_use]
    pub fn permits_selector(&self, selector_labels: &[(Vec<u8>, Vec<u8>)]) -> bool {
        match self {
            Self::Provenance(required) => required.iter().all(|kv| selector_labels.contains(kv)),
            Self::Before(_) | Self::Ref(_) => true,
        }
    }
}

/// One authorization check requested by a route (`Terrane.Authz.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzRequest {
    /// Domain targeted by the request.
    pub domain: Domain,
    /// Target ref path components, or `None` for domain-wide object operations.
    pub ref_name: Option<Vec<Vec<u8>>>,
    /// Verb required by the operation.
    pub verb: Verb,
}

/// The issuer-signed authority block of a [`Token`] (`Terrane.Authz.RootBlock`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBlock {
    /// UTF-8 subject text recorded in commits and logs (excluded from authz decisions).
    pub subject: Vec<u8>,
    /// Maximum grants allowed by this token.
    pub grants: Vec<Grant>,
    /// Token expiry timestamp in Unix seconds (valid while `now < expiry`).
    pub expiry: u64,
    /// Public key of the initial holder.
    pub holder: Vec<u8>,
    /// Optional canonical immutable issuer-signed `(key, value)` claims
    /// (strictly sorted by key; e.g. `("writer_id", ...)`).
    pub claims: Vec<(Vec<u8>, Vec<u8>)>,
}

impl RootBlock {
    /// Constructs an authority block with no issuer claims.
    #[must_use]
    pub const fn new(subject: Vec<u8>, grants: Vec<Grant>, expiry: u64, holder: Vec<u8>) -> Self {
        Self {
            subject,
            grants,
            expiry,
            holder,
            claims: Vec::new(),
        }
    }

    /// Returns a copy of this authority block with `claims` attached.
    #[must_use]
    pub fn with_claims(mut self, claims: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        self.claims = claims;
        self
    }

    /// Returns the authorization [`Scope`] of this authority block
    /// (`Terrane.Authz.RootBlock.scope`).
    #[must_use]
    pub fn scope(&self) -> Scope {
        Scope {
            layers: vec![self.grants.clone()],
            caveats: vec![Caveat::Before(self.expiry)],
        }
    }
}

/// One attenuation block narrowing a [`Token`] (`Terrane.Authz.Block`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Grants permitted by this block (intersected with all prior blocks).
    pub grants: Vec<Grant>,
    /// Additional caveats enforced on every request.
    pub caveats: Vec<Caveat>,
    /// Public key of the delegated holder.
    pub holder: Vec<u8>,
}

impl Block {
    /// Returns the authorization [`Scope`] of this attenuation block
    /// (`Terrane.Authz.Block.scope`).
    #[must_use]
    pub fn scope(&self) -> Scope {
        Scope {
            layers: vec![self.grants.clone()],
            caveats: self.caveats.clone(),
        }
    }
}

/// An attenuation [`Block`] paired with the previous holder's signature
/// (`Terrane.Authz.Link`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Attenuation block payload.
    pub block: Block,
    /// Signature by the preceding holder over `(previous_signature, block)`.
    pub signature: Vec<u8>,
}

/// Proof-of-Possession binding tuple for a WAL writer token
/// (`Terrane.Authz.WriterBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterBinding {
    /// Public key of the token's final holder (must sign WAL segments).
    pub holder: Vec<u8>,
    /// Domain the writer is authorized to append WAL segments under.
    pub domain: Domain,
    /// Writer inbox identifier under `<domain>/wal/<writer_id>/`.
    pub writer_id: Vec<u8>,
    /// Expected root expiry bound in the issuer-signed authority block.
    pub expiry: u64,
}

/// An attenuated capability token (`Terrane.Authz.Token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Authority block signed by an issuer.
    pub root: RootBlock,
    /// Issuer signature over the authority block.
    pub signature: Vec<u8>,
    /// Attenuation links, oldest first.
    pub links: Vec<Link>,
}

impl Token {
    /// Returns a new token with one attenuation link appended
    /// (`Terrane.Authz.Token.append`).
    #[must_use]
    pub fn append(&self, block: Block, signature: Vec<u8>) -> Self {
        let mut links = self.links.clone();
        links.push(Link { block, signature });
        Self {
            root: self.root.clone(),
            signature: self.signature.clone(),
            links,
        }
    }

    /// Computes the canonical token identifier (`Terrane.Authz.Token.id`
    /// instantiated with `Terrane.Ident.id` and `Terrane.Format.Token.Message.root`).
    ///
    /// Explicitly implements double domain-prefixing:
    ///
    /// ```text
    /// Token.id = BLAKE3("terrane-token-v1\0" ++ "terrane-token-root-v1\0" ++ CBOR(root))
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::Cbor`] if encoding `self.root` fails.
    pub fn id(&self) -> Result<Digest, AuthzError> {
        let root_preimage = Message::Root(&self.root).bytes()?;
        Ok(object_id(Kind::Token, &root_preimage))
    }

    /// Alias for [`Self::id`] computing the double domain-prefixed BLAKE3
    /// canonical token identifier.
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError::Cbor`] if encoding `self.root` fails.
    pub fn id_blake3(&self) -> Result<Digest, AuthzError> {
        self.id()
    }

    /// Returns the combined [`Scope`] of all blocks in the chain
    /// (`Terrane.Authz.Token.scope`).
    #[must_use]
    pub fn scope(&self) -> Scope {
        let mut scope = self.root.scope();
        for link in &self.links {
            scope = scope.meet(link.block.scope());
        }
        scope
    }

    /// Returns the deduplicated list of domains this token may read
    /// (`Terrane.Authz.Token.readable`).
    ///
    /// A domain is readable if and only if every block in the chain has a
    /// non-WAL grant permitting [`Verb::Read`] on that domain. Order of first
    /// appearance in `root.grants` is preserved.
    #[must_use]
    pub fn readable_domains(&self) -> Vec<Domain> {
        let scope = self.scope();
        let mut readable = Vec::new();
        for grant in &self.root.grants {
            let domain = &grant.domain;
            if readable.contains(domain) {
                continue;
            }
            let read_probe = AuthzRequest {
                domain: domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            };
            let allowed_everywhere = scope
                .layers
                .iter()
                .all(|layer| layer.iter().any(|g| g.covers(&read_probe)));
            if allowed_everywhere {
                readable.push(domain.clone());
            }
        }
        readable
    }

    /// Returns the public key of the token's final holder
    /// (`Terrane.Authz.Token.holder`).
    #[must_use]
    pub fn holder(&self) -> &[u8] {
        self.links
            .last()
            .map_or(self.root.holder.as_slice(), |link| {
                link.block.holder.as_slice()
            })
    }

    /// Returns the signature of the token's final block
    /// (`Terrane.Authz.Token.lastSignature`).
    #[must_use]
    pub fn last_signature(&self) -> &[u8] {
        self.links
            .last()
            .map_or(self.signature.as_slice(), |link| link.signature.as_slice())
    }

    /// Verifies the issuer signature and every link signature along the chain
    /// (`Terrane.Authz.Token.verified`).
    #[must_use]
    pub fn verified<S: TokenSignatureScheme>(&self, scheme: &S, issuers: &[Vec<u8>]) -> bool {
        let Ok(root_bytes) = scheme.encode(Preimage::Root(&self.root)) else {
            return false;
        };
        let issued = issuers
            .iter()
            .any(|issuer| scheme.verify(issuer, &root_bytes, &self.signature));
        if !issued {
            return false;
        }

        let mut holder = self.root.holder.as_slice();
        let mut previous = self.signature.as_slice();
        for link in &self.links {
            let Ok(block_bytes) = scheme.encode(Preimage::Block {
                previous,
                block: &link.block,
            }) else {
                return false;
            };
            if !scheme.verify(holder, &block_bytes, &link.signature) {
                return false;
            }
            holder = link.block.holder.as_slice();
            previous = link.signature.as_slice();
        }
        true
    }

    /// Returns whether every [`Caveat::Provenance`] in the attenuation chain
    /// permits a read selector carrying `selector_labels`
    /// (`Terrane.Authz.Token.permitsSelector`).
    #[must_use]
    pub fn permits_selector(&self, selector_labels: &[(Vec<u8>, Vec<u8>)]) -> bool {
        self.links.iter().all(|link| {
            link.block
                .caveats
                .iter()
                .all(|caveat| caveat.permits_selector(selector_labels))
        })
    }

    /// Returns whether this token authorizes a writer to append to
    /// `(binding.domain, binding.writer_id)` at server-observed object creation
    /// time `server_created_at` (`Terrane.Authz.Token.authorizesWriter`).
    #[must_use]
    pub fn authorizes_writer<S: TokenSignatureScheme>(
        &self,
        scheme: &S,
        issuers: &[Vec<u8>],
        server_created_at: u64,
        binding: &WriterBinding,
    ) -> bool {
        if !valid_writer_id(&binding.writer_id) {
            return false;
        }
        if self.holder() != binding.holder.as_slice() || self.root.expiry != binding.expiry {
            return false;
        }
        let has_writer_claim = self
            .root
            .claims
            .iter()
            .any(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && v == &binding.writer_id);
        if !has_writer_claim {
            return false;
        }
        let req = AuthzRequest {
            domain: binding.domain.clone(),
            ref_name: Some(wal_ref_path(&binding.writer_id)),
            verb: Verb::Commit,
        };
        self.scope().permits(server_created_at, &req) && self.verified(scheme, issuers)
    }

    /// Full Proof-of-Possession writer binding check including an explicit PoP
    /// signature over `(binding.domain, Some(["wal", writer_id]), Verb::Commit)`
    /// (`Terrane.Authz.Token.bindsWriter`).
    #[must_use]
    pub fn binds_writer<S: TokenSignatureScheme>(
        &self,
        scheme: &S,
        issuers: &[Vec<u8>],
        server_created_at: u64,
        binding: &WriterBinding,
        possession: &[u8],
    ) -> bool {
        if !valid_writer_id(&binding.writer_id) {
            return false;
        }
        if self.holder() != binding.holder.as_slice() || self.root.expiry != binding.expiry {
            return false;
        }
        let has_writer_claim = self
            .root
            .claims
            .iter()
            .any(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && v == &binding.writer_id);
        if !has_writer_claim {
            return false;
        }
        let req = AuthzRequest {
            domain: binding.domain.clone(),
            ref_name: Some(wal_ref_path(&binding.writer_id)),
            verb: Verb::Commit,
        };
        authorize(scheme, issuers, server_created_at, self, &req, possession)
    }
}

/// Abstract preimage passed to a [`TokenSignatureScheme`]
/// (`Terrane.Authz.Preimage`).
#[derive(Debug, Clone, Copy)]
pub enum Preimage<'a> {
    /// Authority block signed by an issuer.
    Root(&'a RootBlock),
    /// Attenuation block chained to the preceding signature.
    Block {
        /// Signature of the preceding block in the token chain.
        previous: &'a [u8],
        /// Attenuation block being signed.
        block: &'a Block,
    },
    /// Possession proof chaining the request to the token's final signature.
    Request {
        /// Signature of the token's final block.
        previous: &'a [u8],
        /// Authorization request being exercised.
        request: &'a AuthzRequest,
    },
}

/// Signature verification and preimage encoding interface (`Terrane.Authz.Scheme`).
pub trait TokenSignatureScheme {
    /// Returns whether `signature` is a valid signature of `message` under `key`.
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// Encodes `preimage` into the exact byte sequence covered by the signature.
    ///
    /// # Errors
    ///
    /// Returns [`AuthzError`] if the preimage cannot be encoded.
    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError>;
}

/// Conjunction of grant layers and caveats across a token chain
/// (`Terrane.Authz.Scope`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// One grant list per block; every layer must contain a covering grant.
    pub layers: Vec<Vec<Grant>>,
    /// Every caveat across all blocks; every caveat must hold.
    pub caveats: Vec<Caveat>,
}

impl Scope {
    /// Returns the meet (intersection) of two scopes (`Terrane.Authz.Scope.meet`).
    #[must_use]
    pub fn meet(mut self, other: Self) -> Self {
        self.layers.extend(other.layers);
        self.caveats.extend(other.caveats);
        self
    }

    /// Returns whether `request` is permitted by every layer and every caveat
    /// (`Terrane.Authz.Scope.permits`).
    #[must_use]
    pub fn permits(&self, now: u64, request: &AuthzRequest) -> bool {
        self.layers
            .iter()
            .all(|grants| grants.iter().any(|grant| grant.covers(request)))
            && self.caveats.iter().all(|caveat| caveat.holds(now, request))
    }
}

/// Evaluates whether `token` with `possession` authorizes `request` at `now`
/// (`Terrane.Authz.authorize`).
///
/// Cheap expiry and scope checks run before cryptographic signature
/// verification while preserving exact equivalence with the conjunction
/// `token.verified && possession_valid && token.scope().permits`.
#[must_use]
pub fn authorize<S: TokenSignatureScheme>(
    scheme: &S,
    issuers: &[Vec<u8>],
    now: u64,
    token: &Token,
    request: &AuthzRequest,
    possession: &[u8],
) -> bool {
    if now >= token.root.expiry {
        return false;
    }
    if !token.scope().permits(now, request) {
        return false;
    }
    if !token.verified(scheme, issuers) {
        return false;
    }
    let Ok(req_bytes) = scheme.encode(Preimage::Request {
        previous: token.last_signature(),
        request,
    }) else {
        return false;
    };
    scheme.verify(token.holder(), &req_bytes, possession)
}

/// Catalog read authorization combining [`authorize`] with mandatory
/// [`Caveat::Provenance`] enforcement over `selector_labels`
/// (`Terrane.Authz.authorizeCatalog`).
#[must_use]
pub fn authorize_catalog<S: TokenSignatureScheme>(
    scheme: &S,
    issuers: &[Vec<u8>],
    now: u64,
    token: &Token,
    request: &AuthzRequest,
    selector_labels: &[(Vec<u8>, Vec<u8>)],
    possession: &[u8],
) -> bool {
    token.permits_selector(selector_labels)
        && authorize(scheme, issuers, now, token, request, possession)
}

/// Returns whether `writer_id` is a valid non-wildcard UTF-8 writer identifier
/// (`Terrane.Authz.validWriterId`).
#[must_use]
pub fn valid_writer_id(writer_id: &[u8]) -> bool {
    valid_writer_name(writer_id)
}

/// Returns the WAL inbox ref path `["wal", writer_id]`
/// (`Terrane.Authz.walRefPath`).
#[must_use]
pub fn wal_ref_path(writer_id: &[u8]) -> Vec<Vec<u8>> {
    vec![WAL_REF_SPACE.to_vec(), writer_id.to_vec()]
}

/// Returns whether `path` lies in the WAL writer namespace (`wal/...`)
/// (`Terrane.Authz.isWalPath`).
#[must_use]
pub fn is_wal_path(path: &[Vec<u8>]) -> bool {
    path.first()
        .is_some_and(|first| first.as_slice() == WAL_REF_SPACE)
}

/// Returns whether an optional request ref lies in the WAL writer namespace
/// (`Terrane.Authz.isWalRef`).
#[must_use]
pub fn is_wal_ref(ref_name: Option<&[Vec<u8>]>) -> bool {
    ref_name.is_some_and(is_wal_path)
}

/// Constructs the standard CI job attenuation block (`Terrane.Authz.jobBlock`):
/// `fork` on `baseline`, `commit` on `branch`, valid strictly before `deadline`.
#[must_use]
pub fn job_block(
    domain: Domain,
    baseline: Vec<Vec<u8>>,
    branch: Vec<Vec<u8>>,
    deadline: u64,
    holder: Vec<u8>,
) -> Block {
    Block {
        grants: vec![
            Grant {
                domain: domain.clone(),
                pattern: Pattern::exact(baseline),
                verbs: vec![Verb::Fork],
            },
            Grant {
                domain,
                pattern: Pattern::exact(branch),
                verbs: vec![Verb::Commit],
            },
        ],
        caveats: vec![Caveat::Before(deadline)],
        holder,
    }
}

/// Constructs a WAL-enabled CI job attenuation block
/// (`Terrane.Authz.walJobBlock`): `commit` on `wal/<writer_id>`, `fork` on
/// `baseline`, and `commit` on `branch`, valid strictly before `deadline`.
#[must_use]
pub fn wal_job_block(
    domain: Domain,
    writer_id: &[u8],
    baseline: Vec<Vec<u8>>,
    branch: Vec<Vec<u8>>,
    deadline: u64,
    holder: Vec<u8>,
) -> Block {
    Block {
        grants: vec![
            Grant {
                domain: domain.clone(),
                pattern: Pattern::exact(wal_ref_path(writer_id)),
                verbs: vec![Verb::Commit],
            },
            Grant {
                domain: domain.clone(),
                pattern: Pattern::exact(baseline),
                verbs: vec![Verb::Fork],
            },
            Grant {
                domain,
                pattern: Pattern::exact(branch),
                verbs: vec![Verb::Commit],
            },
        ],
        caveats: vec![Caveat::Before(deadline)],
        holder,
    }
}

/// Computes the canonical authorization path for reading `(ns, key)` from the
/// catalog (`Terrane.Authz.catalogReadPath`):
///
/// - For `ns == b"refs"`: splits `key` on `/`, requires a non-empty
///   `valid_utf8_name` tail under `heads`, `tags`, or `jobs`, and returns
///   `Some([first, rest...])` (or `None` if malformed).
/// - For any other non-empty `ns`: returns `Some([b"catalog", ns])` (or `None`
///   when `ns` is empty).
#[must_use]
pub fn catalog_read_path(ns: &[u8], key: &[u8]) -> Option<Vec<Vec<u8>>> {
    if ns == REFS_SPACE {
        let parts = split_components(key);
        let (first, rest) = parts.split_first()?;
        let valid_prefix = first.as_slice() == HEADS_SPACE
            || first.as_slice() == TAGS_SPACE
            || first.as_slice() == JOBS_SPACE;
        if valid_prefix && !rest.is_empty() && rest.iter().all(|c| valid_utf8_name(c)) {
            Some(parts)
        } else {
            None
        }
    } else if ns.is_empty() {
        None
    } else {
        Some(vec![CATALOG_SPACE.to_vec(), ns.to_vec()])
    }
}
