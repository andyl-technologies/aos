//! Failures at the browser transport boundary.

/// A failure that changes what the person should do next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fault {
    /// Nobody is signed in any more.
    SignedOut,
    /// The Hub or storage did not answer.
    Unreachable,
}

/// Failure returned by the browser transport boundary.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum TransportError {
    /// No response was observed for a content-bound delegated UploadPart.
    #[error("The provider reply was not observed; original upload progress was preserved")]
    DirectPartUnknown,
    /// No reply to an upload control was observed.
    #[error("The upload control reply was not observed; original progress was preserved")]
    ControlUnknown,
    /// The Hub or storage could not be reached at all.
    #[error("the connection was lost before the Hub replied")]
    Unreachable,
    /// Value-free failure of the direct upload transport boundary.
    #[error("{0}")]
    DirectUpload(&'static str),
    /// The page omitted its session-bound CSRF proof.
    #[error("the page did not provide a CSRF proof")]
    MissingCsrf,
    /// A fetch request could not be constructed or dispatched.
    #[error("request failed: {0}")]
    Request(String),
    /// A fetch response body could not be read.
    #[error("response failed: {0}")]
    Response(String),
    /// The Hub returned a non-success response.
    #[error("{}", crate::hub_reply::describe_refusal(*status, detail))]
    Http {
        /// HTTP status code.
        status: u16,
        /// Bounded, display-safe response detail.
        detail: String,
    },
    /// A request or response failed ProtoJSON serialization.
    #[error("invalid API JSON: {0}")]
    Json(String),
    /// The session-token response omitted required security fields.
    #[error("the Hub returned an invalid browser session token")]
    InvalidSession,
    /// The caller supplied a non-canonical Connect route.
    #[error("the API method path is not canonical")]
    InvalidPath,
    /// A publication upload URL escaped the typed same-origin route.
    #[error("the publication upload URL is not a typed same-origin URL")]
    InvalidUploadUrl,
    /// Both the active bearer and one session refresh were unauthorized.
    #[error("the browser session expired; sign in again")]
    SessionExpired,
}
