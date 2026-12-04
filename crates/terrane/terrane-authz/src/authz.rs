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

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::domain::Domain;

use crate::error::AuthzError;
use crate::pattern::Pattern;
use crate::token::Message;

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
    /// All operations, including raising a ref's fencing epoch.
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
/// Object-level requests (`None`) name no ref and are covered by every pattern.
#[must_use]
pub fn ref_covered(pattern: &Pattern, ref_name: Option<&[Vec<u8>]>) -> bool {
    match ref_name {
        None => true,
        Some(name) => pattern.covers(name),
    }
}

/// Restriction added by an attenuation block (`Terrane.Authz.Caveat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caveat {
    /// Clock must be strictly earlier than `time` (`now < time`).
    Before(u64),
    /// Request's ref (when present) must be covered by `pattern`.
    Ref(Pattern),
    /// Ref `name` in the request's domain must currently have epoch `value`.
    Epoch {
        /// Ref path components (`["heads", "main"]`, etc.).
        name: Vec<Vec<u8>>,
        /// Required fencing epoch.
        value: u64,
    },
}

impl Caveat {
    /// Returns whether this caveat holds at `now` with `epochs` for `request`
    /// (`Terrane.Authz.Caveat.holds`).
    #[must_use]
    pub fn holds<F>(&self, now: u64, epochs: F, request: &AuthzRequest) -> bool
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        match self {
            Self::Before(time) => now < *time,
            Self::Ref(pattern) => ref_covered(pattern, request.ref_name.as_deref()),
            Self::Epoch { name, value } => epochs(&request.domain, name) == *value,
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
}

impl RootBlock {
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
    /// A domain is readable if and only if every block in the chain has a grant
    /// permitting [`Verb::Read`] on that domain. Order of first appearance in
    /// `root.grants` is preserved.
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
    pub fn permits<F>(&self, now: u64, epochs: F, request: &AuthzRequest) -> bool
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        self.layers
            .iter()
            .all(|grants| grants.iter().any(|grant| grant.covers(request)))
            && self
                .caveats
                .iter()
                .all(|caveat| caveat.holds(now, &epochs, request))
    }
}

/// Evaluates whether `token` with `possession` authorizes `request` at `now`
/// (`Terrane.Authz.authorize`).
///
/// Cheap expiry and scope checks run before cryptographic signature
/// verification while preserving exact equivalence with the conjunction
/// `token.verified && possession_valid && token.scope().permits`.
#[must_use]
pub fn authorize<S, F>(
    scheme: &S,
    issuers: &[Vec<u8>],
    now: u64,
    epochs: F,
    token: &Token,
    request: &AuthzRequest,
    possession: &[u8],
) -> bool
where
    S: TokenSignatureScheme,
    F: Fn(&Domain, &[Vec<u8>]) -> u64,
{
    if now >= token.root.expiry {
        return false;
    }
    if !token.scope().permits(now, epochs, request) {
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
