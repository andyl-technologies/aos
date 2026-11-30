//! Connect error codes, structured details, and public failure messages for Hub service methods.

/// Canonical Connect error code for structured [`RpcError`] variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcErrorCode {
    /// An unexpected server-side failure.
    Internal,
    /// The request was malformed.
    InvalidArgument,
    /// The addressed resource does not exist or is hidden from the caller.
    NotFound,
    /// The caller is authenticated but lacks the required permission.
    PermissionDenied,
    /// The caller presented no, or an invalid, credential.
    Unauthenticated,
    /// The resource already exists.
    AlreadyExists,
    /// A precondition on system state was not met.
    FailedPrecondition,
    /// The caller exceeded a rate limit or quota.
    ResourceExhausted,
    /// Every eligible backend was temporarily unavailable.
    Unavailable,
    /// The requested protocol feature is not implemented by this server.
    Unimplemented,
}

impl RpcErrorCode {
    /// Returns the Connect wire error code string (for example `"failed_precondition"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::InvalidArgument => "invalid_argument",
            Self::NotFound => "not_found",
            Self::PermissionDenied => "permission_denied",
            Self::Unauthenticated => "unauthenticated",
            Self::AlreadyExists => "already_exists",
            Self::FailedPrecondition => "failed_precondition",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Unavailable => "unavailable",
            Self::Unimplemented => "unimplemented",
        }
    }

    /// Returns the HTTP status code mapped by the Connect protocol.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Internal => 500,
            Self::InvalidArgument => 400,
            Self::NotFound => 404,
            Self::PermissionDenied => 403,
            Self::Unauthenticated => 401,
            Self::AlreadyExists => 409,
            Self::FailedPrecondition => 400,
            Self::ResourceExhausted => 429,
            Self::Unavailable => 503,
            Self::Unimplemented => 501,
        }
    }
}

/// Stable machine-readable reason codes emitted in Connect `details`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcErrorReason {
    /// Optimistic concurrency version did not match current state.
    StaleResourceVersion,
    /// A reviewed plan expired before application began.
    PlanExpired,
    /// The supplied confirmation hash did not match the reviewed plan.
    ConfirmationHashMismatch,
    /// The requested operation is blocked by an active precondition or fence.
    Blocked,
    /// An idempotency key was reused with different input parameters.
    IdempotencyConflict,
    /// The caller exceeded a rate limit and should back off before retrying.
    RateLimited,
}

impl RpcErrorReason {
    /// Returns the canonical upper-snake-case wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaleResourceVersion => "STALE_RESOURCE_VERSION",
            Self::PlanExpired => "PLAN_EXPIRED",
            Self::ConfirmationHashMismatch => "CONFIRMATION_HASH_MISMATCH",
            Self::Blocked => "BLOCKED",
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::RateLimited => "RATE_LIMITED",
        }
    }
}

/// Structured metadata carried by [`RpcError::Detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcErrorDetail {
    /// Connect error code.
    pub code: RpcErrorCode,
    /// Public human-readable message.
    pub message: String,
    /// Optional machine-readable failure reason.
    pub reason: Option<RpcErrorReason>,
    /// Optional client retry backoff hint in seconds.
    pub retry_after_secs: Option<u64>,
}

/// A registry-hub method failure, tagged with a Connect error code.
///
/// Mirrors the subset of `connectrpc::ErrorCode` the hub uses. The transport
/// renders it as the Connect-JSON error envelope plus an HTTP status. The
/// [`RpcError::Internal`] variant carries no public detail — the underlying
/// error is logged at construction (see [`RpcError::internal`]) and the wire
/// message is the generic `"internal error"`, so a database error never leaks
/// its internals to a caller.
#[derive(Debug)]
pub enum RpcError {
    /// An unexpected server-side failure; detail already logged, not exposed.
    Internal,
    /// The request was malformed (bad argument, bad page token, …).
    InvalidArgument(String),
    /// The addressed resource does not exist (or is hidden from the caller).
    NotFound(String),
    /// The caller is authenticated but lacks the required permission.
    PermissionDenied(String),
    /// The caller presented no, or an invalid, credential.
    Unauthenticated(String),
    /// The resource already exists (unique-constraint conflict).
    AlreadyExists(String),
    /// A precondition on system state was not met.
    FailedPrecondition(String),
    /// The caller exceeded a rate limit or quota.
    ResourceExhausted(String),
    /// Every eligible backend was temporarily unavailable.
    Unavailable(String),
    /// The requested protocol feature is not implemented by this server.
    Unimplemented(String),
    /// An error carrying explicit structured reason and/or retry metadata.
    Detailed(Box<RpcErrorDetail>),
}

impl RpcError {
    /// Build an [`RpcError::Internal`], logging `err` for operators.
    ///
    /// The returned error exposes only `"internal error"` on the wire; the full
    /// chain is written to the `tracing` log so the detail is recoverable
    /// server-side without leaking to the caller.
    #[must_use]
    pub fn internal<E>(err: E) -> Self
    where
        E: Into<anyhow::Error>,
    {
        let err = err.into();
        tracing::error!(error = %format!("{err:#}"), "rpc failed");
        RpcError::Internal
    }

    /// Build a [`RpcError::NotFound`] reading `"{what} not found"`.
    #[must_use]
    pub fn not_found(what: &str) -> Self {
        RpcError::NotFound(format!("{what} not found"))
    }

    /// Build a [`RpcError::InvalidArgument`] from any message.
    #[must_use]
    pub fn invalid(msg: impl Into<String>) -> Self {
        RpcError::InvalidArgument(msg.into())
    }

    /// Build a structured error with an explicit Connect code, reason, and
    /// optional retry hint.
    #[must_use]
    pub fn detailed(
        code: RpcErrorCode,
        message: impl Into<String>,
        reason: Option<RpcErrorReason>,
        retry_after_secs: Option<u64>,
    ) -> Self {
        Self::Detailed(Box::new(RpcErrorDetail {
            code,
            message: message.into(),
            reason,
            retry_after_secs,
        }))
    }

    /// Build a `resource_exhausted` (`429`) rate-limit error carrying both
    /// [`RpcErrorReason::RateLimited`] and a `Retry-After` backoff hint.
    #[must_use]
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::detailed(
            RpcErrorCode::ResourceExhausted,
            message,
            Some(RpcErrorReason::RateLimited),
            Some(retry_after_secs.max(1)),
        )
    }

    /// Build an `unavailable` (`503`) error with an explicit `Retry-After` hint.
    #[must_use]
    pub fn unavailable_retry_after(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::detailed(
            RpcErrorCode::Unavailable,
            message,
            None,
            Some(retry_after_secs.max(1)),
        )
    }

    /// The Connect error code string (e.g. `"not_found"`) for the wire envelope.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            RpcError::Internal => RpcErrorCode::Internal.as_str(),
            RpcError::InvalidArgument(_) => RpcErrorCode::InvalidArgument.as_str(),
            RpcError::NotFound(_) => RpcErrorCode::NotFound.as_str(),
            RpcError::PermissionDenied(_) => RpcErrorCode::PermissionDenied.as_str(),
            RpcError::Unauthenticated(_) => RpcErrorCode::Unauthenticated.as_str(),
            RpcError::AlreadyExists(_) => RpcErrorCode::AlreadyExists.as_str(),
            RpcError::FailedPrecondition(_) => RpcErrorCode::FailedPrecondition.as_str(),
            RpcError::ResourceExhausted(_) => RpcErrorCode::ResourceExhausted.as_str(),
            RpcError::Unavailable(_) => RpcErrorCode::Unavailable.as_str(),
            RpcError::Unimplemented(_) => RpcErrorCode::Unimplemented.as_str(),
            RpcError::Detailed(detail) => detail.code.as_str(),
        }
    }

    /// The human-readable message for the wire envelope.
    ///
    /// [`RpcError::Internal`] returns the generic `"internal error"`; all other
    /// variants return their carried message.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            RpcError::Internal => "internal error",
            RpcError::InvalidArgument(m)
            | RpcError::NotFound(m)
            | RpcError::PermissionDenied(m)
            | RpcError::Unauthenticated(m)
            | RpcError::AlreadyExists(m)
            | RpcError::FailedPrecondition(m)
            | RpcError::ResourceExhausted(m)
            | RpcError::Unavailable(m)
            | RpcError::Unimplemented(m) => m,
            RpcError::Detailed(detail) => {
                if detail.code == RpcErrorCode::Internal {
                    "internal error"
                } else {
                    &detail.message
                }
            }
        }
    }

    /// The HTTP status the Connect protocol maps this code to.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            RpcError::Internal => RpcErrorCode::Internal.http_status(),
            RpcError::InvalidArgument(_) => RpcErrorCode::InvalidArgument.http_status(),
            RpcError::NotFound(_) => RpcErrorCode::NotFound.http_status(),
            RpcError::PermissionDenied(_) => RpcErrorCode::PermissionDenied.http_status(),
            RpcError::Unauthenticated(_) => RpcErrorCode::Unauthenticated.http_status(),
            RpcError::AlreadyExists(_) => RpcErrorCode::AlreadyExists.http_status(),
            RpcError::FailedPrecondition(_) => RpcErrorCode::FailedPrecondition.http_status(),
            RpcError::ResourceExhausted(_) => RpcErrorCode::ResourceExhausted.http_status(),
            RpcError::Unavailable(_) => RpcErrorCode::Unavailable.http_status(),
            RpcError::Unimplemented(_) => RpcErrorCode::Unimplemented.http_status(),
            RpcError::Detailed(detail) => detail.code.http_status(),
        }
    }

    /// Returns the structured machine-readable reason code, if one applies.
    #[must_use]
    pub fn reason(&self) -> Option<RpcErrorReason> {
        match self {
            RpcError::Detailed(detail) => detail.reason,
            RpcError::FailedPrecondition(message) => infer_precondition_reason(message),
            RpcError::ResourceExhausted(message) => {
                if message.to_ascii_lowercase().contains("rate limit") {
                    Some(RpcErrorReason::RateLimited)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Returns the suggested client retry backoff in seconds, when present.
    #[must_use]
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            RpcError::Detailed(detail) => detail.retry_after_secs,
            RpcError::ResourceExhausted(message) | RpcError::Unavailable(message) => {
                extract_retry_after_secs(message)
            }
            _ => None,
        }
    }

    /// Builds a wire [`aos_hub_api::ErrorDetail`] when structured metadata exists.
    #[must_use]
    pub fn wire_detail(&self) -> Option<aos_hub_api::ErrorDetail> {
        let reason = self.reason();
        let retry_after_secs = self.retry_after_secs();
        if reason.is_none() && retry_after_secs.is_none() {
            return None;
        }
        Some(aos_hub_api::ErrorDetail {
            reason: reason.map(|r| r.as_str().to_string()).unwrap_or_default(),
            retry_after_seconds: retry_after_secs.unwrap_or_default(),
        })
    }

    /// Maps a topology read failure without turning temporary exhaustion into 500.
    pub(in crate::service) fn surface_read(error: anyhow::Error) -> Self {
        if crate::placement_read::classify_read_error(&error)
            == crate::placement_read::ReadFailureClass::Retryable
        {
            tracing::warn!(error = %format!("{error:#}"), "all eligible surface backends unavailable");
            RpcError::Unavailable(
                "all eligible storage backends are temporarily unavailable".into(),
            )
        } else {
            RpcError::internal(error)
        }
    }

    /// Maps publish-lease contention and coordinator outages separately.
    pub(in crate::service) fn publish_lease(error: crate::lease::LeaseAcquireError) -> Self {
        match error {
            crate::lease::LeaseAcquireError::Conflict(holder) => RpcError::FailedPrecondition(
                format!("registry publication lease is held by {holder}"),
            ),
            crate::lease::LeaseAcquireError::Unavailable(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "publish lease coordinator unavailable"
                );
                RpcError::Unavailable(
                    "registry publication coordination is temporarily unavailable".into(),
                )
            }
        }
    }
}

fn infer_precondition_reason(message: &str) -> Option<RpcErrorReason> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("confirmation hash") || lower.contains("confirmation_hash") {
        Some(RpcErrorReason::ConfirmationHashMismatch)
    } else if lower.contains("idempotency key") {
        Some(RpcErrorReason::IdempotencyConflict)
    } else if lower.contains("plan expired") || lower.contains("plan is expired") {
        Some(RpcErrorReason::PlanExpired)
    } else if lower.contains("resource version")
        || lower.contains("resource revision")
        || lower.contains("version is stale")
    {
        Some(RpcErrorReason::StaleResourceVersion)
    } else if lower.contains("blocked") || lower.contains("blocker") {
        Some(RpcErrorReason::Blocked)
    } else {
        None
    }
}

fn extract_retry_after_secs(message: &str) -> Option<u64> {
    let lower = message.to_ascii_lowercase();
    let tail = lower.split("retry after ").nth(1)?;
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok().filter(|secs| *secs > 0)
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for RpcError {}

#[cfg(test)]
mod tests {
    use super::{RpcError, RpcErrorCode, RpcErrorReason};

    #[test]
    fn infers_canonical_precondition_reasons_without_changing_variants() {
        assert_eq!(
            RpcError::FailedPrecondition("membership resource version is stale".into()).reason(),
            Some(RpcErrorReason::StaleResourceVersion)
        );
        assert_eq!(
            RpcError::FailedPrecondition("plan expired before apply began".into()).reason(),
            Some(RpcErrorReason::PlanExpired)
        );
        assert_eq!(
            RpcError::FailedPrecondition(
                "confirmation hash does not match the reviewed plan".into()
            )
            .reason(),
            Some(RpcErrorReason::ConfirmationHashMismatch)
        );
        assert_eq!(
            RpcError::FailedPrecondition(
                "plan idempotency key was already used for different input".into()
            )
            .reason(),
            Some(RpcErrorReason::IdempotencyConflict)
        );
        assert_eq!(
            RpcError::FailedPrecondition("deletion is blocked by active placements".into())
                .reason(),
            Some(RpcErrorReason::Blocked)
        );
    }

    #[test]
    fn extracts_retry_after_from_rate_limit_messages_and_explicit_details() {
        let legacy = RpcError::ResourceExhausted(
            "org creation rate limit exceeded; retry after 42s".into(),
        );
        assert_eq!(legacy.reason(), Some(RpcErrorReason::RateLimited));
        assert_eq!(legacy.retry_after_secs(), Some(42));

        let explicit = RpcError::rate_limited("slow down", 15);
        assert_eq!(explicit.code(), "resource_exhausted");
        assert_eq!(explicit.http_status(), 429);
        assert_eq!(explicit.reason(), Some(RpcErrorReason::RateLimited));
        assert_eq!(explicit.retry_after_secs(), Some(15));

        let unavailable = RpcError::unavailable_retry_after("backend busy", 5);
        assert_eq!(unavailable.code(), "unavailable");
        assert_eq!(unavailable.http_status(), 503);
        assert_eq!(unavailable.retry_after_secs(), Some(5));

        let internal = RpcError::detailed(RpcErrorCode::Internal, "secret sql error", None, None);
        assert_eq!(internal.message(), "internal error");
    }
}
