//! Closed gateway outcomes, HTTP statuses, CBOR error bodies, Linux errnos,
//! and client retry advice (`Terrane.Wire.Errors`).
//!
//! ```text
//! outcome               status  code  body                      errno
//! ok                    200     0     route's own body          0
//! created               201     1     route's own body          0
//! pending               202     14    none                      0
//! partialContent        206     2     range bytes               0
//! notModified           304     3     none                      0
//! redirect              307     4     none; Location header     0
//! absent                404     5     [5]                       2    ENOENT
//! conflict              412     6     [6, [] | [bytes record]]  116  ESTALE
//! preconditionRequired  428     7     [7]                       22   EINVAL
//! invalid               400     8     [8]                       22   EINVAL
//! tooLarge              413     9     [9]                       27   EFBIG
//! unavailable           503     10    [10, uint seconds]        11   EAGAIN
//! readOnly              405     11    [11]                      30   EROFS
//! quota                 507     12    [12]                      122  EDQUOT
//! notServed             421     13    [13, text home]           95   EOPNOTSUPP
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::refs::RefRecord;
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};

use crate::error::WireError;

/// Closed set of 15 gateway outcomes (`Terrane.Wire.Outcome`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `200 OK`: request served.
    Ok,
    /// `201 Created`: new pack or ref record stored.
    Created,
    /// `202 Accepted`: pack upload accepted but hidden behind an old tombstone.
    Pending,
    /// `206 Partial Content`: requested byte range of a pack follows.
    PartialContent,
    /// `304 Not Modified`: ref record still has the caller's `If-None-Match` sequence.
    NotModified,
    /// `307 Temporary Redirect`: object bytes are at `location`.
    Redirect(Vec<u8>),
    /// `404 Not Found`: object/ref does not exist or caller is unauthorized.
    Absent,
    /// `412 Precondition Failed`: CAS ref write lost; carries current record if readable.
    Conflict(Option<RefRecord>),
    /// `428 Precondition Required`: ref PUT carried zero or two conditions.
    PreconditionRequired,
    /// `400 Bad Request`: malformed request or failed verification.
    Invalid,
    /// `413 Content Too Large`: body exceeded gateway limit.
    TooLarge,
    /// `503 Service Unavailable`: transient outage; retry after `retry_after` seconds.
    Unavailable(u64),
    /// `405 Method Not Allowed`: store is open read-only.
    ReadOnly,
    /// `507 Insufficient Storage`: write would exceed store quota.
    Quota,
    /// `421 Misdirected Request`: server does not serve this route; forward to `home`.
    NotServed(Vec<u8>),
}

/// Payload-free discriminant capturing the bijection between HTTP status and CBOR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutcomeKind {
    /// `200` <-> `0`
    Ok,
    /// `201` <-> `1`
    Created,
    /// `202` <-> `14`
    Pending,
    /// `206` <-> `2`
    PartialContent,
    /// `304` <-> `3`
    NotModified,
    /// `307` <-> `4`
    Redirect,
    /// `404` <-> `5`
    Absent,
    /// `412` <-> `6`
    Conflict,
    /// `428` <-> `7`
    PreconditionRequired,
    /// `400` <-> `8`
    Invalid,
    /// `413` <-> `9`
    TooLarge,
    /// `503` <-> `10`
    Unavailable,
    /// `405` <-> `11`
    ReadOnly,
    /// `507` <-> `12`
    Quota,
    /// `421` <-> `13`
    NotServed,
}

impl OutcomeKind {
    /// Returns the HTTP status code corresponding to this outcome kind.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Created => 201,
            Self::Pending => 202,
            Self::PartialContent => 206,
            Self::NotModified => 304,
            Self::Redirect => 307,
            Self::Absent => 404,
            Self::Conflict => 412,
            Self::PreconditionRequired => 428,
            Self::Invalid => 400,
            Self::TooLarge => 413,
            Self::Unavailable => 503,
            Self::ReadOnly => 405,
            Self::Quota => 507,
            Self::NotServed => 421,
        }
    }

    /// Returns the wire CBOR outcome code corresponding to this outcome kind.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Ok => 0,
            Self::Created => 1,
            Self::PartialContent => 2,
            Self::NotModified => 3,
            Self::Redirect => 4,
            Self::Absent => 5,
            Self::Conflict => 6,
            Self::PreconditionRequired => 7,
            Self::Invalid => 8,
            Self::TooLarge => 9,
            Self::Unavailable => 10,
            Self::ReadOnly => 11,
            Self::Quota => 12,
            Self::NotServed => 13,
            Self::Pending => 14,
        }
    }

    /// Maps an HTTP status code back to its unique [`OutcomeKind`].
    #[must_use]
    pub const fn from_status(status: u16) -> Option<Self> {
        match status {
            200 => Some(Self::Ok),
            201 => Some(Self::Created),
            202 => Some(Self::Pending),
            206 => Some(Self::PartialContent),
            304 => Some(Self::NotModified),
            307 => Some(Self::Redirect),
            404 => Some(Self::Absent),
            412 => Some(Self::Conflict),
            428 => Some(Self::PreconditionRequired),
            400 => Some(Self::Invalid),
            413 => Some(Self::TooLarge),
            503 => Some(Self::Unavailable),
            405 => Some(Self::ReadOnly),
            507 => Some(Self::Quota),
            421 => Some(Self::NotServed),
            _ => None,
        }
    }

    /// Maps a wire CBOR outcome code back to its unique [`OutcomeKind`].
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Created),
            2 => Some(Self::PartialContent),
            3 => Some(Self::NotModified),
            4 => Some(Self::Redirect),
            5 => Some(Self::Absent),
            6 => Some(Self::Conflict),
            7 => Some(Self::PreconditionRequired),
            8 => Some(Self::Invalid),
            9 => Some(Self::TooLarge),
            10 => Some(Self::Unavailable),
            11 => Some(Self::ReadOnly),
            12 => Some(Self::Quota),
            13 => Some(Self::NotServed),
            14 => Some(Self::Pending),
            _ => None,
        }
    }
}

/// Complete Linux errno enumeration used across Terrane gateways and mounts
/// (`Terrane.Wire.Errno`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Errno {
    /// `ENOENT` (2)
    Absent,
    /// `EIO` (5)
    Io,
    /// `EBADF` (9)
    BadHandle,
    /// `EAGAIN` (11)
    Again,
    /// `ENOTDIR` (20)
    NotDirectory,
    /// `EISDIR` (21)
    IsDirectory,
    /// `EINVAL` (22)
    Invalid,
    /// `EFBIG` (27)
    TooLarge,
    /// `EROFS` (30)
    ReadOnly,
    /// `ENOSYS` (38)
    NotImplemented,
    /// `ELOOP` (40)
    Loop,
    /// `EOPNOTSUPP` (95)
    NotSupported,
    /// `ESTALE` (116)
    Stale,
    /// `EDQUOT` (122)
    Quota,
}

impl Errno {
    /// Returns the Linux numeric errno code (`Terrane.Wire.Errno.code`).
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Absent => 2,
            Self::Io => 5,
            Self::BadHandle => 9,
            Self::Again => 11,
            Self::NotDirectory => 20,
            Self::IsDirectory => 21,
            Self::Invalid => 22,
            Self::TooLarge => 27,
            Self::ReadOnly => 30,
            Self::NotImplemented => 38,
            Self::Loop => 40,
            Self::NotSupported => 95,
            Self::Stale => 116,
            Self::Quota => 122,
        }
    }

    /// Returns the canonical POSIX macro name (`Terrane.Wire.Errno.name`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "ENOENT",
            Self::Io => "EIO",
            Self::BadHandle => "EBADF",
            Self::Again => "EAGAIN",
            Self::NotDirectory => "ENOTDIR",
            Self::IsDirectory => "EISDIR",
            Self::Invalid => "EINVAL",
            Self::TooLarge => "EFBIG",
            Self::ReadOnly => "EROFS",
            Self::NotImplemented => "ENOSYS",
            Self::Loop => "ELOOP",
            Self::NotSupported => "EOPNOTSUPP",
            Self::Stale => "ESTALE",
            Self::Quota => "EDQUOT",
        }
    }
}

impl Outcome {
    /// Returns the payload-free [`OutcomeKind`] of this outcome.
    #[must_use]
    pub const fn kind(&self) -> OutcomeKind {
        match self {
            Self::Ok => OutcomeKind::Ok,
            Self::Created => OutcomeKind::Created,
            Self::Pending => OutcomeKind::Pending,
            Self::PartialContent => OutcomeKind::PartialContent,
            Self::NotModified => OutcomeKind::NotModified,
            Self::Redirect(_) => OutcomeKind::Redirect,
            Self::Absent => OutcomeKind::Absent,
            Self::Conflict(_) => OutcomeKind::Conflict,
            Self::PreconditionRequired => OutcomeKind::PreconditionRequired,
            Self::Invalid => OutcomeKind::Invalid,
            Self::TooLarge => OutcomeKind::TooLarge,
            Self::Unavailable(_) => OutcomeKind::Unavailable,
            Self::ReadOnly => OutcomeKind::ReadOnly,
            Self::Quota => OutcomeKind::Quota,
            Self::NotServed(_) => OutcomeKind::NotServed,
        }
    }

    /// Returns the HTTP status code (`Terrane.Wire.Outcome.status`).
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.kind().status()
    }

    /// Returns the wire CBOR outcome code (`Terrane.Wire.Outcome.code`).
    #[must_use]
    pub const fn code(&self) -> u64 {
        self.kind().code()
    }

    /// Returns the canonical outcome name string used in wire diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Created => "created",
            Self::Pending => "pending",
            Self::PartialContent => "partialContent",
            Self::NotModified => "notModified",
            Self::Redirect(_) => "redirect",
            Self::Absent => "absent",
            Self::Conflict(_) => "conflict",
            Self::PreconditionRequired => "preconditionRequired",
            Self::Invalid => "invalid",
            Self::TooLarge => "tooLarge",
            Self::Unavailable(_) => "unavailable",
            Self::ReadOnly => "readOnly",
            Self::Quota => "quota",
            Self::NotServed(_) => "notServed",
        }
    }

    /// Returns whether this outcome is a success (`Terrane.Wire.Outcome.success`).
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(
            self,
            Self::Ok
                | Self::Created
                | Self::Pending
                | Self::PartialContent
                | Self::NotModified
                | Self::Redirect(_)
        )
    }

    /// Returns whether this outcome is transient (`Terrane.Wire.Outcome.transient`).
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::Conflict(_))
    }

    /// Returns the `Retry-After` seconds if this outcome sends one.
    #[must_use]
    pub const fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Unavailable(seconds) => Some(*seconds),
            _ => None,
        }
    }

    /// Returns the `Location` header bytes if this outcome sends one.
    #[must_use]
    pub fn location(&self) -> Option<&[u8]> {
        match self {
            Self::Redirect(loc) => Some(loc.as_slice()),
            _ => None,
        }
    }

    /// Returns the mapped Linux [`Errno`], or `None` for successes
    /// (`Terrane.Wire.Outcome.error`).
    #[must_use]
    pub const fn error(&self) -> Option<Errno> {
        match self {
            Self::Ok
            | Self::Created
            | Self::Pending
            | Self::PartialContent
            | Self::NotModified
            | Self::Redirect(_) => None,
            Self::Absent => Some(Errno::Absent),
            Self::Conflict(_) => Some(Errno::Stale),
            Self::PreconditionRequired | Self::Invalid => Some(Errno::Invalid),
            Self::TooLarge => Some(Errno::TooLarge),
            Self::Unavailable(_) => Some(Errno::Again),
            Self::ReadOnly => Some(Errno::ReadOnly),
            Self::Quota => Some(Errno::Quota),
            Self::NotServed(_) => Some(Errno::NotSupported),
        }
    }

    /// Returns the numeric Linux errno, or `0` for successes (`Terrane.Wire.Outcome.errno`).
    #[must_use]
    pub const fn errno(&self) -> u32 {
        match self.error() {
            Some(errno) => errno.code(),
            None => 0,
        }
    }

    /// Builds the failure CBOR [`CborValue`], or `None` for successes
    /// (`Terrane.Wire.Outcome.body`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Format`] if encoding an embedded conflict ref record fails.
    pub fn body_cbor(&self) -> Result<Option<CborValue>, WireError> {
        let value = match self {
            Self::Ok
            | Self::Created
            | Self::Pending
            | Self::PartialContent
            | Self::NotModified
            | Self::Redirect(_) => return Ok(None),
            Self::Absent => CborValue::Array(vec![CborValue::Uint(5)]),
            Self::Conflict(None) => {
                CborValue::Array(vec![CborValue::Uint(6), CborValue::Array(Vec::new())])
            }
            Self::Conflict(Some(record)) => CborValue::Array(vec![
                CborValue::Uint(6),
                CborValue::Array(vec![CborValue::Bytes(encode_ref_record(record)?)]),
            ]),
            Self::PreconditionRequired => CborValue::Array(vec![CborValue::Uint(7)]),
            Self::Invalid => CborValue::Array(vec![CborValue::Uint(8)]),
            Self::TooLarge => CborValue::Array(vec![CborValue::Uint(9)]),
            Self::Unavailable(seconds) => {
                CborValue::Array(vec![CborValue::Uint(10), CborValue::Uint(*seconds)])
            }
            Self::ReadOnly => CborValue::Array(vec![CborValue::Uint(11)]),
            Self::Quota => CborValue::Array(vec![CborValue::Uint(12)]),
            Self::NotServed(home) => {
                CborValue::Array(vec![CborValue::Uint(13), CborValue::Text(home.clone())])
            }
        };
        Ok(Some(value))
    }

    /// Encodes the failure CBOR body bytes, or `None` for successes.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding fails.
    pub fn encode_body(&self) -> Result<Option<Vec<u8>>, WireError> {
        match self.body_cbor()? {
            Some(value) => Ok(Some(cbor_encode(&value)?)),
            None => Ok(None),
        }
    }

    /// Decodes a failure CBOR body into its typed [`Outcome`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if CBOR decoding fails, the error code is unknown,
    /// or the payload shape does not match the code.
    pub fn decode_error_body(bytes: &[u8]) -> Result<Self, WireError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(WireError::InvalidLayout { kind: "error body" })?;
        let Some(CborValue::Uint(code)) = items.first() else {
            return Err(WireError::InvalidLayout { kind: "error body" });
        };
        match (*code, items.len()) {
            (5, 1) => Ok(Self::Absent),
            (6, 2) => {
                let inner = items[1].as_array().ok_or(WireError::InvalidLayout {
                    kind: "conflict body",
                })?;
                match inner.len() {
                    0 => Ok(Self::Conflict(None)),
                    1 => {
                        let raw = inner[0].as_bytes().ok_or(WireError::InvalidLayout {
                            kind: "conflict body",
                        })?;
                        Ok(Self::Conflict(Some(decode_ref_record(raw)?)))
                    }
                    _ => Err(WireError::InvalidLayout {
                        kind: "conflict body",
                    }),
                }
            }
            (7, 1) => Ok(Self::PreconditionRequired),
            (8, 1) => Ok(Self::Invalid),
            (9, 1) => Ok(Self::TooLarge),
            (10, 2) => {
                let seconds = items[1].as_uint().ok_or(WireError::InvalidLayout {
                    kind: "unavailable body",
                })?;
                Ok(Self::Unavailable(seconds))
            }
            (11, 1) => Ok(Self::ReadOnly),
            (12, 1) => Ok(Self::Quota),
            (13, 2) => {
                let home = items[1].as_text_bytes().ok_or(WireError::InvalidLayout {
                    kind: "notServed body",
                })?;
                Ok(Self::NotServed(home.to_vec()))
            }
            (other, _) => Err(WireError::UnknownOutcome {
                status: 0,
                code: other,
            }),
        }
    }
}

/// Internal handler conclusion before wire projection (`Terrane.Wire.Finding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Request was unauthorized, unauthenticated, or replayed; always sent as [`Outcome::Absent`].
    Refused,
    /// Request was authorized and produced `Outcome`.
    Found(Outcome),
}

impl Finding {
    /// Projects this finding onto the wire (`Terrane.Wire.Finding.outcome`):
    /// [`Self::Refused`] maps identically to [`Outcome::Absent`].
    #[must_use]
    pub fn into_outcome(self) -> Outcome {
        match self {
            Self::Refused => Outcome::Absent,
            Self::Found(outcome) => outcome,
        }
    }
}

/// What a client should do next after receiving an [`Outcome`] (`Terrane.Wire.Advice`).
///
/// When acting on [`Self::Retry`], the client MUST re-sign the logical request
/// with a fresh `(timestamp, nonce)` in `Terrane-Proof` and MUST NOT replay the
/// original proof header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advice {
    /// Request completed.
    Done,
    /// Re-query `has` before relying on the uploaded pack.
    Recheck,
    /// Follow the redirect `location` URL.
    Follow(Vec<u8>),
    /// Stop; retrying would produce the same failure.
    Stop,
    /// Retry the same logical request after `after` seconds, re-signing with a
    /// fresh `(timestamp, nonce)` in `Terrane-Proof`.
    Retry(u64),
    /// Re-read the ref and reconcile with `terrane_core::refs::conclude`.
    Reread,
    /// Resend the request to the `home` gateway.
    Elsewhere(Vec<u8>),
}

/// Computes client [`Advice`] for `outcome` (`Terrane.Wire.advice`).
///
/// Set `ref_write` to `true` for ref PUT requests so `503 Unavailable` yields
/// [`Advice::Reread`] instead of blind retry.
#[must_use]
pub fn advice(ref_write: bool, outcome: &Outcome) -> Advice {
    match outcome {
        Outcome::Ok | Outcome::Created | Outcome::PartialContent | Outcome::NotModified => {
            Advice::Done
        }
        Outcome::Pending => Advice::Recheck,
        Outcome::Redirect(location) => Advice::Follow(location.clone()),
        Outcome::Conflict(_) => Advice::Reread,
        Outcome::Unavailable(seconds) => {
            if ref_write {
                Advice::Reread
            } else {
                Advice::Retry(*seconds)
            }
        }
        Outcome::NotServed(home) => Advice::Elsewhere(home.clone()),
        Outcome::Absent
        | Outcome::PreconditionRequired
        | Outcome::Invalid
        | Outcome::TooLarge
        | Outcome::ReadOnly
        | Outcome::Quota => Advice::Stop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_code_bijection_and_error_roundtrip() {
        let all = [
            OutcomeKind::Ok,
            OutcomeKind::Created,
            OutcomeKind::Pending,
            OutcomeKind::PartialContent,
            OutcomeKind::NotModified,
            OutcomeKind::Redirect,
            OutcomeKind::Absent,
            OutcomeKind::Conflict,
            OutcomeKind::PreconditionRequired,
            OutcomeKind::Invalid,
            OutcomeKind::TooLarge,
            OutcomeKind::Unavailable,
            OutcomeKind::ReadOnly,
            OutcomeKind::Quota,
            OutcomeKind::NotServed,
        ];
        for kind in all {
            assert_eq!(OutcomeKind::from_status(kind.status()), Some(kind));
            assert_eq!(OutcomeKind::from_code(kind.code()), Some(kind));
        }

        for outcome in [
            Outcome::Absent,
            Outcome::Conflict(None),
            Outcome::PreconditionRequired,
            Outcome::Invalid,
            Outcome::TooLarge,
            Outcome::Unavailable(30),
            Outcome::ReadOnly,
            Outcome::Quota,
            Outcome::NotServed(b"https://home.example".to_vec()),
        ] {
            let Ok(Some(encoded)) = outcome.encode_body() else {
                panic!("expected error body");
            };
            let Ok(decoded) = Outcome::decode_error_body(&encoded) else {
                panic!("decode error body");
            };
            assert_eq!(decoded, outcome);
        }
    }
}
