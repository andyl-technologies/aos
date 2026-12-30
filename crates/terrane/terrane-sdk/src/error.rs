//! Structured error taxonomy, retry guidance, and boxed 8-byte [`Error`] type.
//!
//! Every fallible operation in `terrane-sdk` returns [`Result<T>`], whose
//! [`Error`] is heap-boxed so `size_of::<Error>() == size_of::<usize>()` keeps
//! happy-path `Result` stack frames compact. Underlying transport, wire, format,
//! cryptographic, and OS errors are preserved via [`std::error::Error::source`]
//! without exposing internal crate types in the public API.

use std::fmt;
use std::time::Duration;

#[cfg(feature = "gateway")]
use terrane_wire::Outcome;

/// Convenience result alias using the SDK's boxed [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// High-level semantic category of a Terrane SDK failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Caller supplied malformed input (invalid digest, name, range, or parameter).
    InvalidInput,
    /// Client or trust-policy configuration is incomplete, inconsistent, or unsafe.
    InvalidConfig,
    /// A mutating operation was attempted against a read-only store or gateway.
    ReadOnly,
    /// A payload, stream, metadata record, or response exceeded its allowed size cap.
    TooLarge,
    /// Requested object, blob, manifest, or catalog entry does not exist.
    NotFound,
    /// Caller credentials were missing, expired, malformed, or lacked required grants.
    Unauthorized,
    /// Requested artifact or catalog entry has been permanently recalled or revoked.
    Recalled,
    /// Optimistic concurrency conflict (such as a contested WAL sequence slot).
    Conflict,
    /// A non-idempotent WAL append failed with an ambiguous outcome; callers must
    /// re-read the writer's WAL head before deciding whether to retry.
    UncertainCommit,
    /// Operation would exceed the store or namespace storage quota.
    QuotaExceeded,
    /// Tree checkout or materialization refused an unsafe path, symlink, or policy violation.
    CheckoutRefused,
    /// Cryptographic signature, content digest, framing, or catalog proof failed verification.
    IntegrityViolation,
    /// Signed snapshot or timestamp failed freshness, clock-skew, or rollback-floor checks.
    StaleMetadata,
    /// Remote gateway or backing object store is temporarily unavailable or rate-limiting.
    Unavailable,
    /// Operation exceeded its configured connect or request timeout.
    Timeout,
    /// Gateway redirect or home-routing hops were exhausted or refused by security policy.
    RedirectExhausted,
    /// Local filesystem or operating-system I/O failure.
    Io,
    /// Unexpected internal invariant failure or entropy acquisition error.
    Internal,
}

impl ErrorKind {
    /// Returns a concise stable snake_case identifier for diagnostics and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::InvalidConfig => "invalid_config",
            Self::ReadOnly => "read_only",
            Self::TooLarge => "too_large",
            Self::NotFound => "not_found",
            Self::Unauthorized => "unauthorized",
            Self::Recalled => "recalled",
            Self::Conflict => "conflict",
            Self::UncertainCommit => "uncertain_commit",
            Self::QuotaExceeded => "quota_exceeded",
            Self::CheckoutRefused => "checkout_refused",
            Self::IntegrityViolation => "integrity_violation",
            Self::StaleMetadata => "stale_metadata",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::RedirectExhausted => "redirect_exhausted",
            Self::Io => "io",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Actionable retry guidance attached to an [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RetryAdvice {
    /// Retrying the same request will not succeed without changing inputs or state.
    DoNotRetry,
    /// Safe to retry the same logical request after the suggested backoff delay.
    Retry {
        /// Optional server-advised minimum delay before retrying.
        after: Option<Duration>,
    },
    /// Must re-read authoritative state (such as a writer's WAL head) before
    /// deciding whether and how to retry.
    RereadBeforeRetry {
        /// Optional server-advised minimum delay before re-reading.
        after: Option<Duration>,
    },
}

type BoxedSource = Box<dyn std::error::Error + Send + Sync + 'static>;

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    message: String,
    operation: Option<&'static str>,
    subject: Option<String>,
    http_status: Option<u16>,
    retry: RetryAdvice,
    source: Option<BoxedSource>,
}

/// Compact, boxed error returned by all fallible operations in `terrane-sdk`.
pub struct Error {
    inner: Box<ErrorInner>,
}

impl Error {
    /// Returns the semantic [`ErrorKind`] classifying this failure.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.inner.kind
    }

    /// Returns structured retry guidance for this failure.
    #[must_use]
    pub fn retry_advice(&self) -> RetryAdvice {
        self.inner.retry
    }

    /// Returns `true` when the failure may succeed upon retrying or re-reading.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        !matches!(self.inner.retry, RetryAdvice::DoNotRetry)
    }

    /// Returns `true` when [`Self::kind`] is [`ErrorKind::NotFound`].
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.inner.kind == ErrorKind::NotFound
    }

    /// Returns the HTTP status code observed from a gateway or cloud store, if any.
    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        self.inner.http_status
    }

    /// Returns the logical SDK operation that failed, when recorded.
    #[must_use]
    pub fn operation(&self) -> Option<&'static str> {
        self.inner.operation
    }

    /// Returns the subject (such as a domain, path, key, or endpoint) associated
    /// with the failure, when recorded.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.inner.subject.as_deref()
    }

    /// Returns the human-readable diagnostic message for this error.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.inner.message
    }

    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let retry = default_retry_for_kind(kind);
        Self {
            inner: Box::new(ErrorInner {
                kind,
                message: message.into(),
                operation: None,
                subject: None,
                http_status: None,
                retry,
                source: None,
            }),
        }
    }

    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, message)
    }

    #[allow(dead_code)]
    pub(crate) fn invalid_config(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidConfig, message)
    }

    pub(crate) fn with_operation(mut self, operation: &'static str) -> Self {
        self.inner.operation = Some(operation);
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.inner.subject = Some(subject.into());
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_http_status(mut self, status: u16) -> Self {
        self.inner.http_status = Some(status);
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_retry(mut self, retry: RetryAdvice) -> Self {
        self.inner.retry = retry;
        self
    }

    pub(crate) fn with_source<E>(mut self, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.inner.source = Some(Box::new(source));
        self
    }

    #[allow(dead_code)]
    pub(crate) fn from_io(
        operation: &'static str,
        subject: Option<String>,
        err: std::io::Error,
    ) -> Self {
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorKind::Unauthorized,
            std::io::ErrorKind::TimedOut => ErrorKind::Timeout,
            std::io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            _ => ErrorKind::Io,
        };
        let mut sdk_err = Self::new(kind, err.to_string())
            .with_operation(operation)
            .with_source(err);
        if let Some(sub) = subject {
            sdk_err = sdk_err.with_subject(sub);
        }
        sdk_err
    }

    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub(crate) fn from_secret_error(
        operation: &'static str,
        subject: impl Into<String>,
        err: terrane_config::secret::SecretError,
    ) -> Self {
        use terrane_config::secret::SecretError;

        let kind = match &err {
            SecretError::NotRegularFile | SecretError::InsecurePermissions { .. } => {
                ErrorKind::Unauthorized
            }
            SecretError::FileTooLarge => ErrorKind::TooLarge,
            SecretError::InvalidPath
            | SecretError::InvalidSeedFormat
            | SecretError::InvalidNixSigningKeyFormat => ErrorKind::InvalidInput,
            SecretError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                ErrorKind::NotFound
            }
            SecretError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {
                ErrorKind::Unauthorized
            }
            SecretError::Io(_) => ErrorKind::Io,
        };

        Self::new(kind, err.to_string())
            .with_operation(operation)
            .with_subject(subject)
            .with_source(err)
    }

    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub(crate) fn from_store_error(
        operation: &'static str,
        subject: Option<String>,
        err: terrane_store::StoreError,
    ) -> Self {
        use terrane_store::StoreError;

        let (kind, retry, status) = classify_store_error(&err);
        let msg = err.to_string();

        let mut sdk_err = Self::new(kind, msg)
            .with_operation(operation)
            .with_retry(retry)
            .with_source(err);

        if let Some(code) = status {
            sdk_err = sdk_err.with_http_status(code);
        }
        if let Some(sub) = subject {
            sdk_err = sdk_err.with_subject(sub);
        }

        // Preserve NotFound semantics for Io(NotFound) when wrapped in StoreError.
        if let Some(src) = sdk_err.inner.source.as_ref()
            && let Some(StoreError::Io(io_err)) = src.downcast_ref::<StoreError>()
            && io_err.kind() == std::io::ErrorKind::NotFound
        {
            sdk_err.inner.kind = ErrorKind::NotFound;
        }

        sdk_err
    }
}

const fn default_retry_for_kind(kind: ErrorKind) -> RetryAdvice {
    match kind {
        ErrorKind::Unavailable | ErrorKind::Timeout => RetryAdvice::Retry { after: None },
        ErrorKind::Conflict | ErrorKind::UncertainCommit => {
            RetryAdvice::RereadBeforeRetry { after: None }
        }
        ErrorKind::InvalidInput
        | ErrorKind::InvalidConfig
        | ErrorKind::ReadOnly
        | ErrorKind::TooLarge
        | ErrorKind::NotFound
        | ErrorKind::Unauthorized
        | ErrorKind::Recalled
        | ErrorKind::QuotaExceeded
        | ErrorKind::CheckoutRefused
        | ErrorKind::IntegrityViolation
        | ErrorKind::StaleMetadata
        | ErrorKind::RedirectExhausted
        | ErrorKind::Io
        | ErrorKind::Internal => RetryAdvice::DoNotRetry,
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
fn classify_store_error(err: &terrane_store::StoreError) -> (ErrorKind, RetryAdvice, Option<u16>) {
    use terrane_store::StoreError;

    match err {
        StoreError::ReadOnly => (ErrorKind::ReadOnly, RetryAdvice::DoNotRetry, None),
        StoreError::KeyClassViolation { .. }
        | StoreError::ProbeKeyForbidden
        | StoreError::InvalidBackendKey { .. } => {
            (ErrorKind::InvalidInput, RetryAdvice::DoNotRetry, None)
        }
        StoreError::Format(_) => (ErrorKind::InvalidInput, RetryAdvice::DoNotRetry, None),
        StoreError::Authz(_) => (ErrorKind::Unauthorized, RetryAdvice::DoNotRetry, None),
        StoreError::Catalog(_) => (ErrorKind::IntegrityViolation, RetryAdvice::DoNotRetry, None),
        #[cfg(feature = "gateway")]
        StoreError::Wire(_) => (ErrorKind::IntegrityViolation, RetryAdvice::DoNotRetry, None),
        StoreError::Io(io_err) => {
            let kind = match io_err.kind() {
                std::io::ErrorKind::NotFound => ErrorKind::NotFound,
                std::io::ErrorKind::PermissionDenied => ErrorKind::Unauthorized,
                std::io::ErrorKind::TimedOut => ErrorKind::Timeout,
                _ => ErrorKind::Io,
            };
            (kind, default_retry_for_kind(kind), None)
        }
        StoreError::Errno { .. } => (ErrorKind::Io, RetryAdvice::DoNotRetry, None),
        StoreError::S3 { message, .. } => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("timeout") || lower.contains("timed out") {
                (ErrorKind::Timeout, RetryAdvice::Retry { after: None }, None)
            } else if lower.contains("accessdenied") || lower.contains("forbidden") {
                (ErrorKind::Unauthorized, RetryAdvice::DoNotRetry, None)
            } else {
                (
                    ErrorKind::Unavailable,
                    RetryAdvice::Retry { after: None },
                    None,
                )
            }
        }
        StoreError::Http { status, message } => classify_http_error(*status, message),
        #[cfg(feature = "gateway")]
        StoreError::GatewayOutcome { status, outcome } => {
            classify_gateway_outcome(*status, outcome)
        }
        StoreError::WalWriteReread {
            status,
            retry_after_secs,
            ..
        } => (
            ErrorKind::UncertainCommit,
            RetryAdvice::RereadBeforeRetry {
                after: retry_after_secs.map(Duration::from_secs),
            },
            *status,
        ),
        StoreError::InvalidTimestamp { .. } => {
            (ErrorKind::StaleMetadata, RetryAdvice::DoNotRetry, None)
        }
        StoreError::InvalidResponse { message } => {
            let kind = classify_invalid_response(message);
            (kind, default_retry_for_kind(kind), None)
        }
        StoreError::Entropy { .. } => (ErrorKind::Internal, RetryAdvice::DoNotRetry, None),
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
fn classify_http_error(
    status: Option<u16>,
    message: &str,
) -> (ErrorKind, RetryAdvice, Option<u16>) {
    match status {
        Some(401 | 403) => (ErrorKind::Unauthorized, RetryAdvice::DoNotRetry, status),
        Some(404) => (ErrorKind::NotFound, RetryAdvice::DoNotRetry, status),
        Some(405) => (ErrorKind::ReadOnly, RetryAdvice::DoNotRetry, status),
        Some(408 | 504) => (
            ErrorKind::Timeout,
            RetryAdvice::Retry { after: None },
            status,
        ),
        Some(409 | 412) => (
            ErrorKind::Conflict,
            RetryAdvice::RereadBeforeRetry { after: None },
            status,
        ),
        Some(413) => (ErrorKind::TooLarge, RetryAdvice::DoNotRetry, status),
        Some(421) => (
            ErrorKind::RedirectExhausted,
            RetryAdvice::DoNotRetry,
            status,
        ),
        Some(429 | 500..=599) => (
            ErrorKind::Unavailable,
            RetryAdvice::Retry { after: None },
            status,
        ),
        Some(400..=499) => (ErrorKind::InvalidInput, RetryAdvice::DoNotRetry, status),
        _ => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                (
                    ErrorKind::Timeout,
                    RetryAdvice::Retry { after: None },
                    status,
                )
            } else if lower.contains("redirect") || lower.contains("421") {
                (
                    ErrorKind::RedirectExhausted,
                    RetryAdvice::DoNotRetry,
                    status,
                )
            } else if lower.contains("plaintext http://") || lower.contains("unsupported endpoint")
            {
                (ErrorKind::InvalidConfig, RetryAdvice::DoNotRetry, status)
            } else {
                (
                    ErrorKind::Unavailable,
                    RetryAdvice::Retry { after: None },
                    status,
                )
            }
        }
    }
}

#[cfg(feature = "gateway")]
fn classify_gateway_outcome(
    status: u16,
    outcome: &Outcome,
) -> (ErrorKind, RetryAdvice, Option<u16>) {
    match outcome {
        Outcome::Absent => {
            let kind = if matches!(status, 401 | 403) {
                ErrorKind::Unauthorized
            } else {
                ErrorKind::NotFound
            };
            (kind, RetryAdvice::DoNotRetry, Some(status))
        }
        Outcome::Conflict => (
            ErrorKind::Conflict,
            RetryAdvice::RereadBeforeRetry { after: None },
            Some(status),
        ),
        Outcome::PreconditionRequired | Outcome::Invalid => (
            ErrorKind::InvalidInput,
            RetryAdvice::DoNotRetry,
            Some(status),
        ),
        Outcome::TooLarge => (ErrorKind::TooLarge, RetryAdvice::DoNotRetry, Some(status)),
        Outcome::Unavailable(secs) => (
            ErrorKind::Unavailable,
            RetryAdvice::Retry {
                after: Some(Duration::from_secs(*secs)),
            },
            Some(status),
        ),
        Outcome::ReadOnly => (ErrorKind::ReadOnly, RetryAdvice::DoNotRetry, Some(status)),
        Outcome::Quota => (
            ErrorKind::QuotaExceeded,
            RetryAdvice::DoNotRetry,
            Some(status),
        ),
        Outcome::NotServed(_) => (
            ErrorKind::RedirectExhausted,
            RetryAdvice::DoNotRetry,
            Some(status),
        ),
        Outcome::Ok
        | Outcome::Created
        | Outcome::Pending
        | Outcome::PartialContent
        | Outcome::Redirect(_) => (ErrorKind::Internal, RetryAdvice::DoNotRetry, Some(status)),
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
fn classify_invalid_response(message: &str) -> ErrorKind {
    let lower = message.to_ascii_lowercase();
    if lower.contains("freshness")
        || lower.contains("local_floor_seq")
        || lower.contains("below local_floor")
        || lower.contains("missing required signed timestamp")
        || lower.contains("missing signed timestamp")
        || lower.contains("missing required verified signed snapshot")
        || lower.contains("missing signed snapshot")
    {
        ErrorKind::StaleMetadata
    } else if lower.contains("exhausted") && lower.contains("cas retries") {
        ErrorKind::Conflict
    } else if lower.contains("not found") || lower.contains("required store record is missing") {
        ErrorKind::NotFound
    } else if lower.contains("exceeds limit") || lower.contains("exceeded maximum") {
        ErrorKind::TooLarge
    } else if lower.contains("requires non-empty trusted") {
        ErrorKind::InvalidConfig
    } else {
        ErrorKind::IntegrityViolation
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.inner.kind)?;
        if let Some(op) = self.inner.operation {
            write!(f, " during `{op}`")?;
        }
        if let Some(ref sub) = self.inner.subject {
            write!(f, " ({sub})")?;
        }
        if let Some(status) = self.inner.http_status {
            write!(f, " [HTTP {status}]")?;
        }
        write!(f, ": {}", self.inner.message)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.inner.kind)
            .field("operation", &self.inner.operation)
            .field("subject", &self.inner.subject)
            .field("http_status", &self.inner.http_status)
            .field("retry", &self.inner.retry)
            .field("message", &self.inner.message)
            .finish()
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.inner
            .source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_is_pointer_sized() {
        assert_eq!(std::mem::size_of::<Error>(), std::mem::size_of::<usize>());
    }

    #[test]
    fn error_accessors_and_retry_advice() {
        let err = Error::new(ErrorKind::UncertainCommit, "503 on wal append")
            .with_operation("publish_wal")
            .with_subject("public/wal/ci-01")
            .with_http_status(503)
            .with_retry(RetryAdvice::RereadBeforeRetry {
                after: Some(Duration::from_secs(7)),
            });

        assert_eq!(err.kind(), ErrorKind::UncertainCommit);
        assert_eq!(err.operation(), Some("publish_wal"));
        assert_eq!(err.subject(), Some("public/wal/ci-01"));
        assert_eq!(err.http_status(), Some(503));
        assert!(err.is_retryable());
        assert!(!err.is_not_found());
        assert_eq!(
            err.retry_advice(),
            RetryAdvice::RereadBeforeRetry {
                after: Some(Duration::from_secs(7))
            }
        );

        let nf = Error::new(ErrorKind::NotFound, "missing blob");
        assert!(nf.is_not_found());
        assert!(!nf.is_retryable());
    }
}
