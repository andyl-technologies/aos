//! Short-lived HS256 JWTs minted from a validated provisioning token.
//!
//! A client exchanges its long-lived provisioning secret at
//! `POST /oauth2/token` for one of these access tokens; the JWT then rides
//! every machine-path request in `Authorization: Bearer`. The token is
//! self-describing: it carries the owner, stable scope and explicit permission
//! verbs. RPC and direct-effect gates also validate the exact live token or
//! browser session and immutable account incarnation against current SQL.
//!
//! The HS256 signing and verification are implemented directly over `hmac` +
//! `sha2` (no `jsonwebtoken`/`ring`), so this compiles to
//! `wasm32-unknown-unknown` for the Cloudflare Worker. These access tokens are
//! short-lived and never persisted, so the only contract is mint↔verify
//! self-consistency.
//!
//! # Claim shape
//!
//! The HS256-signed payload ([`Claims`]) is:
//!
//! ```text
//! {
//!   "sub":        "1f0c…",                 token id (UUID) it was minted from
//!   "owner_kind": "user",                  "user" | "service_account"
//!   "owner_id":   42,                      owning principal's row id
//!   "owner_incarnation": "4d12…",          immutable account UUID (optional)
//!   "browser_session_id_hash": "f21a…",    validated cookie hash (browser only)
//!   "scope":      "project:0123…",         stable scope the token is bound to
//!   "perms":      ["read","publish"],      permission verbs (snake-case)
//!   "provenance": "access_token",          backing credential family
//!   "authz_version": "stable-scope-2",     authorization-model epoch
//!   "iat":        1718200000,              issued-at, Unix seconds
//!   "exp":        1718200900               expiry, Unix seconds
//! }
//! ```
//!
//! The token wire form is the standard compact JWT
//! `base64url(header).base64url(claims).base64url(HMAC-SHA256(header.claims))`,
//! with a fixed `{"alg":"HS256","typ":"JWT"}` header.
//!
//! The secret is an HS256 symmetric key ([`JwtKeys`]); supply a stable key
//! in production so tokens survive a restart, or let [`JwtKeys::random`]
//! generate an ephemeral 32-byte key for tests and dev mode.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::identity::TokenAuth;
use aos_oci_types::RepositoryName;

/// HMAC-SHA256 keyed by the JWT signing secret.
type HmacSha256 = Hmac<Sha256>;

/// base64url, no padding — the JWT segment encoding (RFC 7515).
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The fixed compact-JWS header for an HS256 token.
const HEADER_JSON: &[u8] = br#"{"alg":"HS256","typ":"JWT"}"#;

/// Domain-separated compact-JWS header for OCI repository tokens.
const OCI_HEADER_JSON: &[u8] = br#"{"alg":"HS256","typ":"application/vnd.aos.oci-token+jwt"}"#;

/// Authorization-model epoch embedded in every newly minted access token.
///
/// Verification rejects any other value, including tokens minted before the
/// stable-scope cutover. Increment this whenever claim interpretation or the
/// authorization graph changes incompatibly.
pub const AUTHORIZATION_CLAIMS_VERSION: &str = "stable-scope-2";

/// Authorization-model epoch for repository-scoped Distribution tokens.
pub const OCI_AUTHORIZATION_CLAIMS_VERSION: &str = "aos-oci-repository-grants-2";

/// Identifies the credential family that produced a Hub bearer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BearerProvenance {
    /// A database-backed access token whose lifecycle remains authoritative.
    AccessToken,
    /// A short-lived bearer derived from an authenticated browser session.
    BrowserSession,
}

/// The HS256-signed claims carried by a hub access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Stable subject of the source credential, such as an access-token id.
    pub sub: String,
    /// Owning principal kind: `"user"` or `"service_account"`.
    pub owner_kind: String,
    /// Owning principal's row id.
    pub owner_id: i64,
    /// Immutable account UUID copied from current token or cookie validation.
    ///
    /// Missing values decode legacy tokens but cannot authorize direct work or
    /// current RPC principal checks. Numeric account IDs are recyclable slots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_incarnation: Option<String>,
    /// SHA-256 of a genuinely validated browser session, never its cookie secret.
    ///
    /// API tokens leave this absent. Authentication uses this explicit provenance
    /// rather than interpreting the subject's presentation prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_session_id_hash: Option<String>,
    /// The immutable authorization scope key the token is bound to.
    pub scope: String,
    /// Permission verbs the token grants, as snake-case wire names.
    pub perms: Vec<String>,
    /// Credential family that produced this bearer.
    pub provenance: BearerProvenance,
    /// Authorization-model epoch used to invalidate pre-cutover tokens.
    pub authz_version: String,
    /// Issued-at timestamp (Unix seconds).
    pub iat: i64,
    /// Expiry timestamp (Unix seconds).
    pub exp: i64,
}

impl Claims {
    /// Returns whether these claims match a live parent token's identity and
    /// stay within its stored permission set.
    ///
    /// Every permission carried in `self.perms` must be present in
    /// `parent.permissions` (and `self.perms` must be non-empty). Callers pass
    /// the parent token's persisted grant set so revoking one unrelated owner
    /// permission does not invalidate the whole bearer credential; request
    /// authorization separately intersects each requested `(permission,
    /// target_scope)` with the owner's live memberships.
    #[must_use]
    pub fn matches_token_auth(&self, parent: &TokenAuth) -> bool {
        if self.perms.is_empty() {
            return false;
        }
        let all_claimed_in_parent = self.perms.iter().all(|claimed| {
            parent
                .permissions
                .iter()
                .any(|granted| granted.as_str() == claimed)
        });

        parent.token_id == self.sub
            && parent.owner.kind.as_str() == self.owner_kind
            && parent.owner.id == self.owner_id
            && parent.owner_incarnation == self.owner_incarnation
            && parent.browser_session_id_hash == self.browser_session_id_hash
            && parent.scope.as_str() == self.scope
            && all_claimed_in_parent
    }
}

/// One exact repository/action grant in an OCI Distribution token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciRepositoryGrant {
    /// Exact repository local to the owning registry.
    pub repository: RepositoryName,
    /// Sorted, unique Distribution actions drawn from `pull` and `push`.
    pub actions: Vec<String>,
}

/// Inputs bound into one repository-scoped OCI token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciTokenGrant {
    /// Stable principal or anonymous-session subject.
    pub subject: String,
    /// Original authenticated account kind; absent only for legacy Distribution.
    pub owner_kind: Option<String>,
    /// Original authenticated account UUID; direct control requires this pin.
    pub owner_incarnation: Option<String>,
    /// Exact canonical Distribution service authority.
    pub authority: String,
    /// Stable id of the owning AOS registry incarnation.
    pub registry_stable_id: String,
    /// Sorted, unique repository grants local to that registry.
    pub grants: Vec<OciRepositoryGrant>,
}

/// Claims carried only by a repository-scoped OCI Distribution token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciClaims {
    /// Token-contract epoch.
    pub oci_version: String,
    /// Stable authenticated principal.
    pub sub: String,
    /// Original authenticated account kind, signed with the repository grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<String>,
    /// Original immutable account UUID; never inferred from a later token row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_incarnation: Option<String>,
    /// Exact canonical Distribution service authority.
    pub aud: String,
    /// Stable owning-registry incarnation.
    pub registry: String,
    /// Sorted, unique repository/action grants local to the registry.
    pub grants: Vec<OciRepositoryGrant>,
    /// Issued-at timestamp in Unix seconds.
    pub iat: i64,
    /// Expiry timestamp in Unix seconds.
    pub exp: i64,
}

/// An HS256 signing key set for minting and verifying access tokens.
///
/// Clone-cheap: it holds the active HS256 signing secret plus zero or more
/// retired verification-only secrets for zero-downtime key rotation. Tokens are
/// always minted with the active key and verified against the active key first,
/// falling back to any configured previous keys.
#[derive(Clone)]
pub struct JwtKeys {
    secret: Vec<u8>,
    previous_secrets: Vec<Vec<u8>>,
}

impl JwtKeys {
    /// Builds a key set from raw HS256 secret bytes.
    #[must_use]
    pub fn from_secret(secret: &[u8]) -> JwtKeys {
        JwtKeys {
            secret: secret.to_vec(),
            previous_secrets: Vec::new(),
        }
    }

    /// Builds a key set with one active signing secret and additional
    /// verification-only secrets retained during key rotation.
    #[must_use]
    pub fn from_secrets(primary: &[u8], previous: &[&[u8]]) -> JwtKeys {
        JwtKeys {
            secret: primary.to_vec(),
            previous_secrets: previous.iter().map(|key| key.to_vec()).collect(),
        }
    }

    /// Appends one verification-only previous secret for zero-downtime rotation.
    #[must_use]
    pub fn with_previous_secret(mut self, previous: &[u8]) -> JwtKeys {
        self.previous_secrets.push(previous.to_vec());
        self
    }

    /// Generates an ephemeral key set from 32 random bytes.
    ///
    /// Use this for tests and dev mode where access tokens need not survive
    /// a process restart; production should pass a stable configured
    /// secret to [`JwtKeys::from_secret`].
    #[must_use]
    pub fn random() -> JwtKeys {
        let bytes: [u8; 32] = rand::rng().random();
        JwtKeys::from_secret(&bytes)
    }

    /// HMAC-SHA256 of `msg` under the secret. Infallible (HMAC accepts any key
    /// length).
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret)
            .unwrap_or_else(|_| unreachable!("HMAC-SHA256 accepts any key length"));
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    /// Derives a deterministic, unguessable 64-hex-character lease token bound
    /// to a domain separator and caller/operation material.
    ///
    /// Identical caller retries derive the same token so a lost begin response
    /// can resume without a lease lockout, while distinct callers derive
    /// unrelated tokens that cannot hijack or read another caller's active lease.
    #[must_use]
    pub fn derive_scoped_lease_token(&self, domain: &str, material: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret)
            .unwrap_or_else(|_| unreachable!("HMAC-SHA256 accepts any key length"));
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(material);
        hex::encode(mac.finalize().into_bytes())
    }

    /// Mints a signed access token for a validated provisioning token.
    ///
    /// The claims copy the owner, scope, and permission verbs from `auth`.
    /// The bearer expires after `ttl_secs` or at the parent token's expiry,
    /// whichever comes first.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lifetime, an expired parent token, a
    /// clock failure, an expiry overflow, or claim serialization failure.
    pub fn mint(&self, auth: &TokenAuth, ttl_secs: i64) -> Result<String> {
        self.mint_with_provenance(auth, ttl_secs, BearerProvenance::AccessToken)
    }

    /// Mints a short-lived bearer derived from a live browser session.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lifetime, an expired session, a clock
    /// failure, an expiry overflow, or claim serialization failure.
    pub fn mint_browser_session(&self, auth: &TokenAuth, ttl_secs: i64) -> Result<String> {
        self.mint_with_provenance(auth, ttl_secs, BearerProvenance::BrowserSession)
    }

    fn mint_with_provenance(
        &self,
        auth: &TokenAuth,
        ttl_secs: i64,
        provenance: BearerProvenance,
    ) -> Result<String> {
        let now = unix_now()?;
        let requested_expiry = now
            .checked_add(ttl_secs)
            .context("access token lifetime overflow")?;
        let exp = auth.expires_at.map_or(requested_expiry, |parent_expiry| {
            parent_expiry.min(requested_expiry)
        });
        if exp <= now {
            bail!("access token lifetime is invalid or expired");
        }
        let claims = Claims {
            sub: auth.token_id.clone(),
            owner_kind: auth.owner.kind.as_str().to_string(),
            owner_id: auth.owner.id,
            owner_incarnation: auth.owner_incarnation.clone(),
            browser_session_id_hash: auth.browser_session_id_hash.clone(),
            scope: auth.scope.as_str().to_string(),
            perms: auth
                .permissions
                .iter()
                .map(|p| p.as_str().to_string())
                .collect(),
            provenance,
            authz_version: AUTHORIZATION_CLAIMS_VERSION.to_string(),
            iat: now,
            exp,
        };
        let claims_json = serde_json::to_vec(&claims).context("serializing JWT claims")?;
        let signing_input = format!("{}.{}", B64.encode(HEADER_JSON), B64.encode(claims_json));
        let signature = self.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", B64.encode(signature)))
    }

    /// Verifies a JWT and returns its claims.
    ///
    /// The signature is checked with HS256 (constant-time) and the `exp` claim
    /// is enforced strictly — no clock-skew leeway, so a token whose expiry has
    /// passed is rejected the instant it lapses.
    ///
    /// # Errors
    ///
    /// Returns an error if the token is malformed, the signature is invalid,
    /// the token is expired, its authorization epoch is obsolete, or the
    /// claims cannot be deserialized.
    pub fn verify(&self, token: &str) -> Result<Claims> {
        let claims_bytes = self.verify_compact(token, HEADER_JSON)?;
        let claims: Claims = serde_json::from_slice(&claims_bytes).context("invalid JWT claims")?;
        if claims.authz_version != AUTHORIZATION_CLAIMS_VERSION {
            bail!("JWT was minted for an incompatible authorization model");
        }
        let now = unix_now()?;
        if claims.exp <= now {
            bail!("JWT has expired");
        }
        Ok(claims)
    }

    /// Mints a short-lived token bound to one OCI service and repository.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed grant identity, unsupported actions,
    /// invalid lifetime, clock failure, or claim serialization failure.
    pub fn mint_oci(&self, grant: &OciTokenGrant, ttl_secs: i64) -> Result<String> {
        validate_oci_grant(grant)?;
        if !(1..=900).contains(&ttl_secs) {
            bail!("OCI token lifetime must be between 1 and 900 seconds");
        }
        let now = unix_now()?;
        let claims = OciClaims {
            oci_version: OCI_AUTHORIZATION_CLAIMS_VERSION.to_string(),
            sub: grant.subject.clone(),
            owner_kind: grant.owner_kind.clone(),
            owner_incarnation: grant.owner_incarnation.clone(),
            aud: grant.authority.clone(),
            registry: grant.registry_stable_id.clone(),
            grants: grant.grants.clone(),
            iat: now,
            exp: now + ttl_secs,
        };
        self.mint_compact(OCI_HEADER_JSON, &claims, "OCI token claims")
    }

    /// Verifies an OCI token against the exact request authority and repository.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or expired token, the ordinary Hub JWT
    /// header, an incompatible token epoch, or any authority, registry,
    /// repository, or action mismatch.
    pub fn verify_oci(
        &self,
        token: &str,
        authority: &str,
        registry_stable_id: &str,
        repository: &RepositoryName,
        required_action: &str,
    ) -> Result<OciClaims> {
        let claims = self.verify_oci_claims(token)?;
        if claims.aud != authority
            || claims.registry != registry_stable_id
            || !claims.grants.iter().any(|grant| {
                &grant.repository == repository
                    && grant.actions.iter().any(|action| action == required_action)
            })
        {
            bail!("OCI token is not authorized for this repository request");
        }
        Ok(claims)
    }

    /// Verifies the signature, token type, epoch, lifetime, and grant shape of
    /// an OCI token without applying a request-specific authorization check.
    ///
    /// This split lets the Distribution handler distinguish an invalid
    /// credential (`UNAUTHORIZED`) from a valid token presented for the wrong
    /// authority, registry, repository, or action (`DENIED`).
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed signature or claims body, an ordinary
    /// Hub JWT, an incompatible epoch, an invalid lifetime, or a malformed
    /// repository grant.
    pub fn verify_oci_claims(&self, token: &str) -> Result<OciClaims> {
        let claims_bytes = self.verify_compact(token, OCI_HEADER_JSON)?;
        let claims: OciClaims =
            serde_json::from_slice(&claims_bytes).context("invalid OCI token claims")?;
        if claims.oci_version != OCI_AUTHORIZATION_CLAIMS_VERSION {
            bail!("OCI token was minted for an incompatible authorization model");
        }
        let now = unix_now()?;
        if claims.exp <= now || claims.iat > now || claims.exp - claims.iat > 900 {
            bail!("OCI token lifetime is invalid or expired");
        }
        let grant = OciTokenGrant {
            subject: claims.sub.clone(),
            owner_kind: claims.owner_kind.clone(),
            owner_incarnation: claims.owner_incarnation.clone(),
            authority: claims.aud.clone(),
            registry_stable_id: claims.registry.clone(),
            grants: claims.grants.clone(),
        };
        validate_oci_grant(&grant)?;
        Ok(claims)
    }

    fn mint_compact<T: Serialize>(
        &self,
        header: &[u8],
        claims: &T,
        context: &'static str,
    ) -> Result<String> {
        let claims_json =
            serde_json::to_vec(claims).with_context(|| format!("serializing {context}"))?;
        let signing_input = format!("{}.{}", B64.encode(header), B64.encode(claims_json));
        let signature = self.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", B64.encode(signature)))
    }

    fn verify_compact(&self, token: &str, expected_header: &[u8]) -> Result<Vec<u8>> {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("invalid JWT: expected three dot-separated segments");
        };
        let header = B64
            .decode(header_b64)
            .context("invalid JWT header base64")?;
        if header != expected_header {
            bail!("invalid JWT: unexpected token type or algorithm");
        }
        let signing_input = format!("{header_b64}.{claims_b64}");
        let signature = B64
            .decode(sig_b64)
            .context("invalid JWT signature base64")?;
        let mut verified = false;
        for candidate in std::iter::once(self.secret.as_slice())
            .chain(self.previous_secrets.iter().map(Vec::as_slice))
        {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(candidate)
                .unwrap_or_else(|_| unreachable!("HMAC-SHA256 accepts any key length"));
            mac.update(signing_input.as_bytes());
            if mac.verify_slice(&signature).is_ok() {
                verified = true;
                break;
            }
        }
        if !verified {
            bail!("invalid JWT signature");
        }
        B64.decode(claims_b64).context("invalid JWT claims base64")
    }
}

fn validate_oci_grant(grant: &OciTokenGrant) -> Result<()> {
    match (&grant.owner_kind, &grant.owner_incarnation) {
        (None, None) => {}
        (Some(kind), Some(incarnation)) => {
            let kind = match kind.as_str() {
                "user" => crate::direct_actor::DirectActorKind::User,
                "service_account" => crate::direct_actor::DirectActorKind::ServiceAccount,
                _ => bail!("OCI owner kind is invalid"),
            };
            crate::direct_actor::DirectActorSlot {
                kind,
                numeric_id: aos_hub_api::direct_upload::WireInteger::new(1),
                incarnation: incarnation.clone(),
            }
            .validate()?;
        }
        _ => bail!("OCI owner pins must be supplied together"),
    }
    for (value, field, maximum) in [
        (grant.subject.as_str(), "OCI token subject", 128_usize),
        (grant.authority.as_str(), "OCI token authority", 255_usize),
        (
            grant.registry_stable_id.as_str(),
            "OCI token registry identity",
            128_usize,
        ),
    ] {
        if value.is_empty()
            || value.len() > maximum
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
        {
            bail!("{field} is malformed");
        }
    }
    if grant.authority != grant.authority.to_ascii_lowercase()
        || grant
            .authority
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'@' | b'?' | b'#'))
    {
        bail!("OCI token authority is not canonical");
    }
    if grant.registry_stable_id.len() != "registry:".len() + 32
        || !grant
            .registry_stable_id
            .strip_prefix("registry:")
            .is_some_and(|opaque| {
                opaque
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
    {
        bail!("OCI token registry identity is not canonical");
    }
    if grant.grants.is_empty() || grant.grants.len() > 8 {
        bail!("OCI token must contain between one and eight repository grants");
    }
    let mut previous_repository = None;
    for repository_grant in &grant.grants {
        if previous_repository
            .as_ref()
            .is_some_and(|previous| previous >= &repository_grant.repository)
        {
            bail!("OCI token repository grants must be sorted and unique");
        }
        previous_repository = Some(repository_grant.repository.clone());
        if repository_grant.actions.is_empty() || repository_grant.actions.len() > 2 {
            bail!("OCI token repository actions are empty or excessive");
        }
        let mut previous_action: Option<&str> = None;
        for action in &repository_grant.actions {
            if !matches!(action.as_str(), "pull" | "push")
                || previous_action.is_some_and(|previous| previous >= action.as_str())
            {
                bail!("OCI token repository actions must be sorted, unique pull/push actions");
            }
            previous_action = Some(action);
        }
    }
    Ok(())
}

/// Returns the current Unix time in seconds (native `SystemTime`, or the
/// Worker's JS `Date.now()` clock on wasm32 — see [`crate::clock`]).
fn unix_now() -> Result<i64> {
    Ok(crate::clock::now_unix_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Permission;
    use crate::domain::Principal;
    use crate::domain::Scope;

    const PROJECT_SCOPE: &str = "project:00000000000000000000000000000001";

    fn sample_auth() -> TokenAuth {
        TokenAuth {
            token_id: "tok-1".to_string(),
            owner: Principal::user(42),
            owner_incarnation: None,
            browser_session_id_hash: None,
            scope: Scope::parse(PROJECT_SCOPE),
            permissions: vec![Permission::Read, Permission::Publish],
            expires_at: None,
        }
    }

    #[test]
    fn mint_and_verify_roundtrip() {
        let keys = JwtKeys::random();
        let token = keys.mint(&sample_auth(), 900).unwrap();
        let claims = keys.verify(&token).unwrap();
        assert_eq!(claims.sub, "tok-1");
        assert_eq!(claims.owner_kind, "user");
        assert_eq!(claims.owner_id, 42);
        assert_eq!(claims.scope, PROJECT_SCOPE);
        assert_eq!(claims.perms, vec!["read", "publish"]);
        assert_eq!(claims.provenance, BearerProvenance::AccessToken);
        assert_eq!(claims.authz_version, AUTHORIZATION_CLAIMS_VERSION);
        assert!(claims.exp > claims.iat);
    }

    #[test]
    fn mint_preserves_explicit_account_and_session_provenance() {
        let keys = JwtKeys::random();
        let mut auth = sample_auth();
        auth.owner_incarnation = Some("00000000-0000-4000-8000-000000000042".into());
        auth.browser_session_id_hash = Some("a".repeat(64));

        let token = keys.mint(&auth, 900).unwrap();
        let claims = keys.verify(&token).unwrap();
        assert_eq!(claims.owner_incarnation, auth.owner_incarnation);
        assert_eq!(claims.browser_session_id_hash, auth.browser_session_id_hash);

        // Neither provenance value can be edited without authenticating new
        // claim bytes with the signing key.
        let segments: Vec<_> = token.split('.').collect();
        let mut forged: serde_json::Value =
            serde_json::from_slice(&B64.decode(segments[1]).unwrap()).unwrap();
        forged["owner_incarnation"] = "00000000-0000-4000-8000-000000000099".into();
        let forged = format!(
            "{}.{}.{}",
            segments[0],
            B64.encode(serde_json::to_vec(&forged).unwrap()),
            segments[2],
        );
        assert!(keys.verify(&forged).is_err());
    }

    #[test]
    fn legacy_claims_decode_without_inventing_current_provenance() {
        let keys = JwtKeys::random();
        let token = keys.mint(&sample_auth(), 900).unwrap();
        let claims = keys.verify(&token).unwrap();
        assert!(claims.owner_incarnation.is_none());
        assert!(claims.browser_session_id_hash.is_none());

        let value: serde_json::Value = serde_json::to_value(&claims).unwrap();
        assert!(value.get("owner_incarnation").is_none());
        assert!(value.get("browser_session_id_hash").is_none());
    }

    #[test]
    fn token_is_three_b64url_segments() {
        let keys = JwtKeys::random();
        let token = keys.mint(&sample_auth(), 900).unwrap();
        let segments: Vec<&str> = token.split('.').collect();
        assert_eq!(segments.len(), 3, "compact JWS has three segments");
        // The header decodes to the fixed HS256 header.
        assert_eq!(B64.decode(segments[0]).unwrap(), HEADER_JSON);
    }

    #[test]
    fn tampered_token_is_rejected() {
        let keys = JwtKeys::random();
        let token = keys.mint(&sample_auth(), 900).unwrap();
        // Flip the last character of the signature segment.
        let mut bytes = token.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(keys.verify(&tampered).is_err());
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let signer = JwtKeys::random();
        let other = JwtKeys::random();
        let token = signer.mint(&sample_auth(), 900).unwrap();
        assert!(other.verify(&token).is_err());
    }

    #[test]
    fn invalid_lifetime_is_rejected() {
        let keys = JwtKeys::random();
        assert!(keys.mint(&sample_auth(), -120).is_err());
    }

    #[test]
    fn bearer_expiry_is_capped_by_parent() {
        let keys = JwtKeys::random();
        let mut auth = sample_auth();
        auth.expires_at = Some(unix_now().unwrap() + 30);

        let token = keys.mint(&auth, 900).unwrap();
        let claims = keys.verify(&token).unwrap();

        assert_eq!(claims.exp, auth.expires_at.unwrap());
    }

    #[test]
    fn obsolete_authorization_epoch_is_rejected() {
        let keys = JwtKeys::random();
        let now = unix_now().unwrap();
        let claims = Claims {
            sub: "tok-1".to_string(),
            owner_kind: "user".to_string(),
            owner_id: 42,
            owner_incarnation: None,
            browser_session_id_hash: None,
            scope: PROJECT_SCOPE.to_string(),
            perms: vec!["read".to_string()],
            provenance: BearerProvenance::AccessToken,
            authz_version: "obsolete-path-scope-v0".to_string(),
            iat: now,
            exp: now + 900,
        };
        let claims_json = serde_json::to_vec(&claims).unwrap();
        let signing_input = format!("{}.{}", B64.encode(HEADER_JSON), B64.encode(claims_json));
        let token = format!(
            "{signing_input}.{}",
            B64.encode(keys.sign(signing_input.as_bytes()))
        );

        assert!(keys.verify(&token).is_err());
    }

    #[test]
    fn malformed_token_is_rejected() {
        let keys = JwtKeys::random();
        assert!(keys.verify("not-a-jwt").is_err());
        assert!(keys.verify("only.two").is_err());
        assert!(keys.verify("a.b.c.d").is_err());
    }

    fn sample_oci_grant() -> OciTokenGrant {
        OciTokenGrant {
            subject: "token:tok-1".to_string(),
            owner_kind: None,
            owner_incarnation: None,
            authority: "containers.example:8443".to_string(),
            registry_stable_id: "registry:0123456789abcdef0123456789abcdef".to_string(),
            grants: vec![OciRepositoryGrant {
                repository: RepositoryName::parse("aos").unwrap(),
                actions: vec!["pull".to_string()],
            }],
        }
    }

    #[test]
    fn oci_tokens_are_exactly_repository_and_authority_bound() {
        let keys = JwtKeys::from_secret(b"oci-token-test-secret");
        let grant = sample_oci_grant();
        let token = keys.mint_oci(&grant, 300).unwrap();
        let repository = &grant.grants[0].repository;

        let claims = keys
            .verify_oci(
                &token,
                &grant.authority,
                &grant.registry_stable_id,
                repository,
                "pull",
            )
            .unwrap();
        assert_eq!(claims.grants, grant.grants);
        assert!(keys
            .verify_oci(
                &token,
                "other.example",
                &grant.registry_stable_id,
                repository,
                "pull"
            )
            .is_err());
        assert!(keys
            .verify_oci(
                &token,
                &grant.authority,
                &grant.registry_stable_id,
                &RepositoryName::parse("other").unwrap(),
                "pull"
            )
            .is_err());
    }

    #[test]
    fn oci_original_owner_pins_roundtrip_and_cannot_be_tampered() {
        let keys = JwtKeys::from_secret(b"oci-original-owner-test-key");
        let mut grant = sample_oci_grant();
        grant.owner_kind = Some("service_account".into());
        grant.owner_incarnation = Some("00000000-0000-4000-8000-000000000042".into());

        let token = keys.mint_oci(&grant, 300).unwrap();
        let claims = keys.verify_oci_claims(&token).unwrap();
        assert_eq!(claims.owner_kind, grant.owner_kind);
        assert_eq!(claims.owner_incarnation, grant.owner_incarnation);

        for (field, replacement) in [
            ("owner_kind", "user"),
            ("owner_incarnation", "00000000-0000-4000-8000-000000000099"),
        ] {
            let segments: Vec<_> = token.split('.').collect();
            let mut value: serde_json::Value =
                serde_json::from_slice(&B64.decode(segments[1]).unwrap()).unwrap();
            value[field] = replacement.into();
            let altered = format!(
                "{}.{}.{}",
                segments[0],
                B64.encode(serde_json::to_vec(&value).unwrap()),
                segments[2]
            );
            assert!(keys.verify_oci_claims(&altered).is_err());
        }
    }

    #[test]
    fn oci_owner_pins_are_closed_and_legacy_absence_is_not_fabricated() {
        let keys = JwtKeys::from_secret(b"oci-owner-shape-test-key");
        let mut grant = sample_oci_grant();
        let legacy = keys.mint_oci(&grant, 300).unwrap();
        let claims = keys.verify_oci_claims(&legacy).unwrap();
        assert!(claims.owner_kind.is_none());
        assert!(claims.owner_incarnation.is_none());
        let value = serde_json::to_value(&claims).unwrap();
        assert!(value.get("owner_kind").is_none());
        assert!(value.get("owner_incarnation").is_none());

        grant.owner_kind = Some("user".into());
        assert!(keys.mint_oci(&grant, 300).is_err());
        grant.owner_incarnation = Some("00000000-0000-4000-8000-000000000042".into());
        assert!(keys.mint_oci(&grant, 300).is_ok());
        grant.owner_kind = Some("org".into());
        assert!(keys.mint_oci(&grant, 300).is_err());
        grant.owner_kind = Some("user".into());
        for malformed in [
            "00000000-0000-4000-0000-000000000042",
            "00000000-0000-1000-8000-000000000042",
            "00000000-0000-4000-C000-000000000042",
        ] {
            grant.owner_incarnation = Some(malformed.into());
            assert!(keys.mint_oci(&grant, 300).is_err());
        }
    }

    #[test]
    fn ordinary_and_oci_tokens_are_domain_separated() {
        let keys = JwtKeys::from_secret(b"domain-separation-test-secret");
        let hub = keys.mint(&sample_auth(), 300).unwrap();
        let grant = sample_oci_grant();
        let oci = keys.mint_oci(&grant, 300).unwrap();
        let repository = &grant.grants[0].repository;

        assert!(keys.verify(&oci).is_err());
        assert!(keys
            .verify_oci(
                &hub,
                &grant.authority,
                &grant.registry_stable_id,
                repository,
                "pull"
            )
            .is_err());
    }

    #[test]
    fn oci_grants_reject_noncanonical_shapes_and_lifetimes() {
        let keys = JwtKeys::random();
        let mut grant = sample_oci_grant();
        grant.grants[0].actions.push("delete".to_string());
        assert!(keys.mint_oci(&grant, 300).is_err());
        grant.grants[0].actions = vec!["pull".to_string()];
        assert!(keys.mint_oci(&grant, 901).is_err());
        assert!(keys.mint_oci(&grant, 0).is_err());
        grant.authority = "EXAMPLE.test".to_string();
        assert!(keys.mint_oci(&grant, 300).is_err());
        grant.authority = "example.test".to_string();
        grant.registry_stable_id = "registry:ABCDEF0123456789ABCDEF0123456789".to_string();
        assert!(keys.mint_oci(&grant, 300).is_err());
    }

    #[test]
    fn oci_tokens_bind_sorted_multi_repository_mount_grants() {
        let keys = JwtKeys::from_secret(b"oci-mount-token-test-secret");
        let mut grant = sample_oci_grant();
        grant.grants[0].actions.push("push".to_string());
        grant.grants.push(OciRepositoryGrant {
            repository: RepositoryName::parse("source").unwrap(),
            actions: vec!["pull".to_string()],
        });
        let token = keys.mint_oci(&grant, 300).unwrap();
        assert!(keys
            .verify_oci(
                &token,
                &grant.authority,
                &grant.registry_stable_id,
                &grant.grants[0].repository,
                "push"
            )
            .is_ok());
        assert!(keys
            .verify_oci(
                &token,
                &grant.authority,
                &grant.registry_stable_id,
                &grant.grants[1].repository,
                "pull"
            )
            .is_ok());
        assert!(keys
            .verify_oci(
                &token,
                &grant.authority,
                &grant.registry_stable_id,
                &grant.grants[1].repository,
                "push"
            )
            .is_err());

        grant.grants.reverse();
        assert!(keys.mint_oci(&grant, 300).is_err());
    }

    #[test]
    fn matches_token_auth_checks_identity_and_non_empty_permission_subset() {
        let keys = JwtKeys::random();
        let parent = sample_auth();
        let full_claims = keys.verify(&keys.mint(&parent, 900).unwrap()).unwrap();
        assert!(full_claims.matches_token_auth(&parent));

        // A narrowed bearer minted after partial grant loss stays within the
        // parent's stored grant set.
        let mut narrowed_auth = parent.clone();
        narrowed_auth.permissions = vec![Permission::Read];
        let narrowed_claims = keys
            .verify(&keys.mint(&narrowed_auth, 900).unwrap())
            .unwrap();
        assert!(narrowed_claims.matches_token_auth(&parent));

        // Empty claims or any permission outside the parent's stored set fail.
        let mut empty_claims = full_claims.clone();
        empty_claims.perms.clear();
        assert!(!empty_claims.matches_token_auth(&parent));

        let mut escalated_claims = full_claims.clone();
        escalated_claims.perms.push("iam.admin".to_string());
        assert!(!escalated_claims.matches_token_auth(&parent));

        let mut wrong_scope = full_claims;
        wrong_scope.scope = "instance".to_string();
        assert!(!wrong_scope.matches_token_auth(&parent));
    }

    #[test]
    fn dual_key_rotation_mints_with_active_and_verifies_previous_secret() {
        let old_keys = JwtKeys::from_secret(&[1_u8; 32]);
        let new_only = JwtKeys::from_secret(&[2_u8; 32]);
        let rotated = JwtKeys::from_secret(&[2_u8; 32]).with_previous_secret(&[1_u8; 32]);
        let stranger = JwtKeys::from_secret(&[3_u8; 32]);
        let auth = sample_auth();

        let old_token = old_keys.mint(&auth, 600).unwrap();
        let new_token = rotated.mint(&auth, 600).unwrap();
        let stranger_token = stranger.mint(&auth, 600).unwrap();

        // Rotated keyring accepts both active and previous secrets, rejecting others.
        assert_eq!(rotated.verify(&old_token).unwrap().sub, auth.token_id);
        assert_eq!(rotated.verify(&new_token).unwrap().sub, auth.token_id);
        assert!(rotated.verify(&stranger_token).is_err());

        // Tokens minted during rotation are always signed with the active secret.
        assert!(new_only.verify(&new_token).is_ok());
        assert!(old_keys.verify(&new_token).is_err());
    }
}
