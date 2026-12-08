//! Optional conditional whole-object PUT experiment and its report validator.
//!
//! The Worker publishes small inline pointers with one signed PUT that carries
//! a destination condition and a provider-verified SHA-256 checksum. This
//! experiment sends those exact request shapes, signed by the same
//! `S3Surface` helpers, to two fresh keys under the run's qualification child:
//!
//! ```text
//! conditional_create           PUT  If-None-Match: *, x-amz-checksum-sha256  -> 200
//! conditional_create_conflict  PUT  If-None-Match: *, other body             -> 412
//! conditional_create_head      HEAD x-amz-checksum-mode: ENABLED             -> first ETag, size, SHA-256
//! conditional_replace          PUT  If-Match: <first ETag>, other body       -> 200, new ETag
//! conditional_replace_stale    PUT  If-Match: <first ETag>, third body       -> 412
//! conditional_replace_head     HEAD x-amz-checksum-mode: ENABLED             -> new ETag, size, SHA-256
//! reject_wrong_put_checksum    PUT  If-None-Match: *, checksum of other bytes -> 400 digest refusal
//! wrong_put_checksum_absent    HEAD on the refused key                       -> 404
//! ```
//!
//! The property is optional for a provider, so a provider that ignores a
//! condition or a checksum does not fail the run. The step that deviates is
//! retained with its actual reply, the experiment stops there, and the report
//! states `unenforced`. Only a complete sequence in which every step held
//! states `enforced`. Service failures other than `501 Not Implemented` leave
//! the write's effect unknown and fail the run like every other experiment.
//!
//! The probe and the report validator share one predicate per step, so a
//! report's state is always re-derivable from its retained observations.

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::direct_upload::valid_direct_etag;
use aos_hub_service::sigv4::DirectWriteCondition;
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

use super::{
    journal::digest,
    model::{Intent, Observation, Phase, Report, ResultKind},
    probe::{direct, now, strong_etag, Probe, METADATA_LIMIT},
    transport::{self, Request, Response},
};

/// Report state when every conditional PUT step held.
pub(super) const ENFORCED: &str = "enforced";

/// Report state when the last retained step recorded a deviation.
pub(super) const UNENFORCED: &str = "unenforced";

/// Ordered experiment steps; a report retains a nonempty trailing prefix.
pub(super) const SEQUENCE: [Phase; 8] = [
    Phase::ConditionalCreate,
    Phase::ConditionalCreateConflict,
    Phase::ConditionalCreateHead,
    Phase::ConditionalReplace,
    Phase::ConditionalReplaceStale,
    Phase::ConditionalReplaceHead,
    Phase::RejectWrongPutChecksum,
    Phase::WrongPutChecksumAbsent,
];

const CHECKSUM_REFUSAL_CODES: [&str; 3] = ["BadDigest", "InvalidDigest", "ChecksumMismatch"];

const SIGNATURE_LIFETIME_SECONDS: u32 = 900;

fn checksum_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
}

/// Converts a reported base64 checksum into the report's hex digest form.
fn reported_sha256(response: &Response) -> Option<String> {
    let encoded = response.checksum_sha256.as_deref()?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    (decoded.len() == 32).then(|| hex::encode(decoded))
}

/// Extracts a short alphanumeric provider error code without requiring one.
///
/// Unlike the required refusals of the main experiment, a deviation may be
/// any well-formed reply, so an absent or unusual document is not an error.
fn provider_code(response: &Response) -> Option<String> {
    let text = std::str::from_utf8(&response.body).ok()?;
    let (_, tail) = text.split_once("<Code>")?;
    let (code, _) = tail.split_once("</Code>")?;
    let bounded = !code.is_empty() && code.len() <= 64;
    (bounded && code.bytes().all(|byte| byte.is_ascii_alphanumeric())).then(|| code.to_owned())
}

/// Classifies a received reply as a settled positive or denied effect.
///
/// # Errors
/// Refuses a server failure other than `501`: such a write may or may not
/// have applied, so its intent stays retained as an unknown effect.
fn settled(response: &Response) -> Result<ResultKind> {
    ensure!(
        response.status < 500 || response.status == 501,
        "provider service failure leaves the conditional write unknown"
    );
    Ok(if (200..300).contains(&response.status) {
        ResultKind::Positive
    } else {
        ResultKind::Denied
    })
}

fn positive(observation: &Observation, status: u16) -> bool {
    matches!(observation.result, ResultKind::Positive) && observation.status == status
}

fn denied(observation: &Observation, status: u16) -> bool {
    matches!(observation.result, ResultKind::Denied) && observation.status == status
}

/// A strong, signable ETag the provider returned for an accepted PUT.
fn written_etag(observation: &Observation) -> Option<&str> {
    observation.etag.as_deref().filter(|etag| {
        valid_direct_etag(etag) && strong_etag(etag).is_ok_and(|strong| strong == *etag)
    })
}

fn accepted_write(observation: &Observation) -> bool {
    positive(observation, 200)
        && written_etag(observation).is_some()
        && observation.actual_size.is_some()
        && observation.actual_sha256.is_some()
}

/// An `If-None-Match` or `If-Match` refusal, with or without an error document.
fn precondition_refused(observation: &Observation) -> bool {
    let code = observation.error_code.as_deref();
    let empty = observation.response_bytes == 0 && observation.response_sha256 == digest(b"");
    denied(observation, 412)
        && (code == Some("PreconditionFailed") || (code.is_none() && empty))
        && observation.actual_size.is_none()
}

/// A checksum-mode HEAD reporting exactly the accepted write's identity.
fn reports_write(observation: &Observation, write: &Observation) -> bool {
    positive(observation, 200)
        && written_etag(write).is_some()
        && observation.etag == write.etag
        && observation.actual_size.is_some()
        && observation.actual_size == write.actual_size
        && observation.actual_sha256 == write.actual_sha256
}

/// Whether the step at `index` held, given the earlier retained steps.
fn held(steps: &[Observation], index: usize) -> bool {
    let observation = &steps[index];
    if observation.phase != SEQUENCE[index] {
        return false;
    }
    match observation.phase {
        Phase::ConditionalCreate => accepted_write(observation),
        Phase::ConditionalCreateConflict | Phase::ConditionalReplaceStale => {
            precondition_refused(observation)
        }
        Phase::ConditionalCreateHead => reports_write(observation, &steps[0]),
        // A replacement with an unchanged identity could not show that the
        // later stale condition names a superseded object.
        Phase::ConditionalReplace => {
            accepted_write(observation)
                && observation.etag != steps[0].etag
                && observation.actual_sha256 != steps[0].actual_sha256
        }
        Phase::ConditionalReplaceHead => reports_write(observation, &steps[3]),
        Phase::RejectWrongPutChecksum => {
            denied(observation, 400)
                && observation
                    .error_code
                    .as_deref()
                    .is_some_and(|code| CHECKSUM_REFUSAL_CODES.contains(&code))
        }
        Phase::WrongPutChecksumAbsent => denied(observation, 404),
        _ => false,
    }
}

/// Recomputes the experiment state from a report's trailing observations.
///
/// Returns the number of conditional PUT observations the report retains.
///
/// # Errors
/// Refuses a missing, reordered or non-trailing experiment, one that
/// continued past a deviation or stopped without one, and a stated
/// `conditional_put_state` that differs from the observations.
pub(super) fn validate(report: &Report) -> Result<usize> {
    let start = report
        .observations
        .iter()
        .position(|observed| SEQUENCE.contains(&observed.phase))
        .context("report lacks the conditional PUT experiment")?;
    let steps = &report.observations[start..];
    ensure!(
        steps.len() <= SEQUENCE.len()
            && steps
                .iter()
                .zip(SEQUENCE)
                .all(|(observed, phase)| observed.phase == phase),
        "conditional PUT experiment is not one ordered trailing sequence"
    );

    let last = steps.len() - 1;
    ensure!(
        (0..last).all(|index| held(steps, index)),
        "conditional PUT experiment continued past a deviation"
    );
    let state = if held(steps, last) {
        ensure!(
            steps.len() == SEQUENCE.len(),
            "conditional PUT experiment stopped without a deviation"
        );
        ENFORCED
    } else {
        UNENFORCED
    };
    ensure!(
        report.conditional_put_state == state,
        "conditional PUT state differs from its retained observations"
    );
    Ok(steps.len())
}

impl Probe {
    /// Runs the conditional PUT experiment and returns its report state.
    ///
    /// # Errors
    /// Returns an error for signing failures, transport failures, malformed
    /// replies and server failures; each leaves its intent retained.
    pub(super) async fn conditional_put(&mut self, run_id: &str) -> Result<&'static str> {
        let key = format!(".aos-direct-qualification/{run_id}/conditional-put");
        let refused_key = format!(".aos-direct-qualification/{run_id}/conditional-put-refused");
        let body = |label: &str| format!("aos conditional put {label} {run_id}\n").into_bytes();
        let (first, second, third) = (body("first"), body("second"), body("third"));
        let start = self.journal.observations.len();

        for (index, phase) in SEQUENCE.into_iter().enumerate() {
            match phase {
                Phase::ConditionalCreate => {
                    self.write(phase, &key, DirectWriteCondition::Absent, &first, &first)
                        .await?
                }
                Phase::ConditionalCreateConflict => {
                    self.write(phase, &key, DirectWriteCondition::Absent, &second, &second)
                        .await?
                }
                Phase::ConditionalCreateHead => {
                    let etag = self.step_etag(start, 0)?;
                    self.checksum_head(phase, &key, Some(&etag), &first).await?
                }
                Phase::ConditionalReplace => {
                    let etag = self.step_etag(start, 0)?;
                    let condition = DirectWriteCondition::Match(&etag);
                    self.write(phase, &key, condition, &second, &second).await?
                }
                Phase::ConditionalReplaceStale => {
                    let etag = self.step_etag(start, 0)?;
                    let condition = DirectWriteCondition::Match(&etag);
                    self.write(phase, &key, condition, &third, &third).await?
                }
                Phase::ConditionalReplaceHead => {
                    let etag = self.step_etag(start, 3)?;
                    self.checksum_head(phase, &key, Some(&etag), &second)
                        .await?
                }
                // The body is the first content but the signed checksum names
                // the third, so only a verifying provider refuses it.
                Phase::RejectWrongPutChecksum => {
                    let condition = DirectWriteCondition::Absent;
                    self.write(phase, &refused_key, condition, &first, &third)
                        .await?
                }
                Phase::WrongPutChecksumAbsent => {
                    self.checksum_head(phase, &refused_key, None, &first)
                        .await?
                }
                _ => anyhow::bail!("conditional PUT selected a different experiment"),
            }
            if !held(&self.journal.observations[start..], index) {
                return Ok(UNENFORCED);
            }
        }
        Ok(ENFORCED)
    }

    /// The ETag of an earlier step that already held as an accepted write.
    fn step_etag(&self, start: usize, step: usize) -> Result<String> {
        let observed = &self.journal.observations[start + step];
        let etag = written_etag(observed).context("conditional PUT step lacks its ETag")?;
        Ok(etag.to_owned())
    }

    async fn write(
        &mut self,
        phase: Phase,
        key: &str,
        condition: DirectWriteCondition<'_>,
        body: &[u8],
        declared: &[u8],
    ) -> Result<()> {
        let signed = self.loaded.surface.direct_conditional_put_request(
            key,
            condition,
            body.len() as u64,
            &checksum_base64(declared),
            now(),
            SIGNATURE_LIFETIME_SECONDS,
        )?;
        let request = direct(signed, Some(body.to_vec()));
        let mut intent = Intent::new(phase, key);
        intent.size = body.len() as u64;
        intent.expected_sha256 = Some(digest(body));
        if let DirectWriteCondition::Match(etag) = condition {
            intent.source_etag = Some(etag.to_owned());
        }

        let exchange = transport::dispatch(&self.loaded, &self.journal, intent, request).await?;
        let (exchange, response) = exchange.read(&self.journal, METADATA_LIMIT, true).await?;
        let result = settled(&response)?;

        // A positive reply means the provider applied exactly these bytes.
        let applied = matches!(result, ResultKind::Positive);
        let actual = applied.then(|| (body.len() as u64, digest(body)));
        let code = (!applied).then(|| provider_code(&response)).flatten();
        exchange.finish(&mut self.journal, &response, result, actual, code)
    }

    async fn checksum_head(
        &mut self,
        phase: Phase,
        key: &str,
        etag: Option<&str>,
        expected: &[u8],
    ) -> Result<()> {
        let signed = self.loaded.surface.direct_checksum_head_request(
            key,
            now(),
            SIGNATURE_LIFETIME_SECONDS,
        )?;
        let request = Request {
            method: reqwest::Method::HEAD,
            url: signed.url,
            headers: signed
                .required_headers
                .into_iter()
                .map(|header| (header.name, header.value))
                .collect(),
            body: None,
        };
        let mut intent = Intent::new(phase, key);
        intent.source_etag = etag.map(str::to_owned);
        intent.size = expected.len() as u64;
        intent.expected_sha256 = Some(digest(expected));

        let exchange = transport::dispatch(&self.loaded, &self.journal, intent, request).await?;
        let (exchange, response) = exchange.read(&self.journal, 0, false).await?;
        let result = settled(&response)?;

        // The reported size and checksum are the provider's own account of
        // the stored object; a missing value cannot match an accepted write.
        let actual = match (&result, response.content_length, reported_sha256(&response)) {
            (ResultKind::Positive, Some(size), Some(sha256)) => Some((size, sha256)),
            _ => None,
        };
        exchange.finish(&mut self.journal, &response, result, actual, None)
    }
}
