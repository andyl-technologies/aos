//! One release: its contents, notes, rollout, and qualification.

use aos_hub_db::db::{ChannelSummary, IndexStatus, RegistryRecord, ReleaseRow};
use aos_hub_model::clock::Instant;
use aos_release_format::evidence::Outcome;
use aos_release_format::plan::ReleaseClass;
use aos_release_format::qualification::QualificationPhase;
use aos_release_format::qualification::claims::{AssuranceLevel, ClaimDisposition, ClaimOutcome};
use aos_release_format::record::{ReleaseRecordV1, record_path};
use maud::{Html, html};

use super::{ReleaseContents, channel_participation, compare_href, content_sections};
use crate::web::browse_pages::{crumb, document, hash, registry_crumbs, state_line};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::release_browse::{ReleaseContext, is_prerelease, unavailable_page};

/// Renders one release's contents, notes, rollout, and publication details.
///
/// `record` must already be verified; the page presents its claims as fact.
#[allow(clippy::too_many_arguments)]
pub(crate) fn release_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    contents: &ReleaseContents,
    notes: Option<&str>,
    channels: &[ChannelSummary],
    record: Option<&ReleaseRecordV1>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let Some(release) = context.release() else {
        return unavailable_page(
            registry,
            status,
            context,
            "releases",
            "This release is unavailable.",
            started,
            session,
        );
    };
    let version = &release.semver;
    let notes = notes.map(str::trim).filter(|notes| !notes.is_empty());

    let body = html! {
        (context.nav(slug, "releases"))
        h1 { "Release " (version) }
        (summary_line(release))
        @if release.signer.is_none() {
            (ui::note(Tone::Warn, "This release is not verified", html! {
                p { "No key this registry trusts has signed it, so there is no proof of who published it." }
            }))
        }
        (contents_tiles(slug, version, contents))
        @if let Some(previous) = previous_release(context, version) {
            p { a href=(compare_href(slug, previous, version)) { "See what changed since " (previous) " →" } }
        }

        @if let Some(notes) = notes {
            section.release-notes {
                h2 { "Release notes" }
                @for paragraph in notes.split("\n\n") { p { (paragraph) } }
            }
        }
        @if let Some(record) = record { (qualification_section(record)) }

        h2 { "Current rollout" }
        p.dim { "Channels that give this release to machines right now." }
        (channel_participation(slug, version, channels))
        (publication_details(release))
    };

    document(
        &format!("Release {version}"),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/releases"), "Releases".into()),
                crumb(version),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

fn summary_line(release: &ReleaseRow) -> Html {
    let prerelease = is_prerelease(&release.semver);
    html! {
        @if prerelease || release.tagged_at.is_some() {
            p {
                @if prerelease { "Prerelease" }
                @if let Some(at) = release.tagged_at {
                    @if prerelease { " · " }
                    "Published " (ui::time(at))
                }
            }
        }
    }
}

/// Finds the release before `version` that a reader would compare it with.
///
/// Stable releases compare with the previous stable one, because intermediate
/// candidates would hide most of the difference.
fn previous_release<'a>(context: &'a ReleaseContext, version: &str) -> Option<&'a str> {
    let stable_only = !is_prerelease(version);
    context
        .releases()
        .iter()
        .map(|release| release.semver.as_str())
        .skip_while(|candidate| *candidate != version)
        .skip(1)
        .find(|candidate| !stable_only || !is_prerelease(candidate))
}

/// Renders the release's content counts as linked tiles.
fn contents_tiles(slug: &str, version: &str, contents: &ReleaseContents) -> Html {
    html! {
        div.release-contents {
            @for (section, label, count) in content_sections(contents) {
                a href=(format!("/{slug}/-/{section}?release={}", urlencode(version))) {
                    span { (label) }
                    strong { @match count { Some(count) => (count), None => "Indexing" } }
                }
            }
        }
    }
}

fn publication_details(release: &ReleaseRow) -> Html {
    html! {
        details {
            summary { "Details" }
            (ui::facts(&[
                ("Commit", hash(&release.commit_oid)),
                ("Tag", hash(&release.tag_oid)),
                ("Published", html! {
                    @match release.tagged_at {
                        Some(at) => (ui::utc(at)),
                        None => "Unknown",
                    }
                }),
                ("Git pack", html! {
                    (if release.pack_present { "Available" } else { "Not advertised" })
                    span.dim { " · one file with the release's whole history, for faster first downloads" }
                }),
                ("Signing key", html! {
                    @match &release.signer {
                        Some(signer) => (hash(signer)),
                        None => "Unverified",
                    }
                }),
            ]))
        }
    }
}

fn release_class_label(class: ReleaseClass) -> &'static str {
    match class {
        ReleaseClass::Edge => "Edge",
        ReleaseClass::Candidate => "Candidate",
        ReleaseClass::Stable => "Stable",
    }
}

fn qualification_phase_label(phase: QualificationPhase) -> &'static str {
    match phase {
        QualificationPhase::Build => "Build",
        QualificationPhase::Staging => "Staging",
        QualificationPhase::Rollout => "Rollout",
        QualificationPhase::Complete => "Complete",
    }
}

fn assurance_level_label(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::A0 => "A0",
        AssuranceLevel::A1 => "A1",
        AssuranceLevel::A2 => "A2",
        AssuranceLevel::A3 => "A3",
    }
}

/// Renders the verified public release record: the qualification outcome,
/// per-claim assurance, the train's support promise, and provenance digests.
///
/// Assurance describes the evidence at admission time, so the admission date
/// sits beside the result rather than implying a standing guarantee.
fn qualification_section(record: &ReleaseRecordV1) -> Html {
    let summary = &record.qualification;
    let (result_class, result) = match summary.result {
        Outcome::Passed => ("ok", "Qualified"),
        Outcome::Failed => ("bad", "Failed qualification"),
    };
    html! {
        h2 { "Qualification" }
        p.dim { "The checks this release went through before publication, as signed by the qualification authority." }
        div.release-facts {
            div.release-fact {
                span { "Result" }
                strong.(result_class) { (result) }
                small.dim { (summary.qualified_at) }
            }
            div.release-fact {
                span { "Class" }
                strong { (release_class_label(record.release_class)) }
                @if let Some(phase) = summary.phase {
                    small.dim { (qualification_phase_label(phase)) " hold point" }
                }
            }
            div.release-fact {
                span { "Policy" }
                strong { (summary.policy_id) }
                small.dim { (hash(&summary.policy_digest.to_string())) }
            }
            div.release-fact { span { "Authority" } strong { (summary.authority_id) } }
            @if let Some(support) = &record.support {
                div.release-fact {
                    span { "Support at release" }
                    strong { (record.train) " " (support.kind.label()) }
                    @if let Some(until) = &support.supported_until { small.dim { "Until " (until) } }
                }
            }
        }
        @if !summary.claims.is_empty() { (claims_table(&summary.claims)) }
        details {
            summary { "Provenance" }
            (ui::facts(&[
                ("Source commit", hash(&record.source_commit)),
                ("Plan", hash(&record.plan_digest.to_string())),
                ("Manifest", hash(&record.manifest_digest.to_string())),
                ("Qualification receipt", hash(&summary.receipt_digest.to_string())),
                ("Report", hash(&summary.report_digest.to_string())),
                ("Record", html! { code { (record_path(record.release_class, &record.version)) } }),
            ]))
        }
    }
}

fn claims_table(claims: &[ClaimOutcome]) -> Html {
    html! {
        p.dim {
            "Assurance levels run from A0 to A3. A higher level means stronger evidence."
        }
        div.table-scroll role="region" aria-label="Qualification claims" tabindex="0" {
            table {
                thead { tr {
                    th scope="col" { "Claim" }
                    th scope="col" { "Required" }
                    th scope="col" { "Achieved" }
                    th scope="col" { "Result" }
                    th scope="col" { "Obligation" }
                } }
                tbody { @for claim in claims {
                    @let (tone, result) = match claim.disposition {
                        ClaimDisposition::Passed => (Tone::Good, "Passed"),
                        ClaimDisposition::Failed => (Tone::Bad, "Failed"),
                        ClaimDisposition::Missing => (Tone::Warn, "Missing"),
                        ClaimDisposition::Stale => (Tone::Warn, "Stale"),
                    };
                    tr {
                        td { (claim.claim_id) }
                        td { (assurance_level_label(claim.required_assurance)) }
                        td { strong { (assurance_level_label(claim.achieved_assurance)) } }
                        td { (ui::badge(tone, result)) }
                        td {
                            @if claim.blocks_release { "Blocks release" }
                            @else { span.dim { "Informational" } }
                        }
                    }
                } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_registry_format::support::SupportKind;

    fn release(version: &str) -> ReleaseRow {
        ReleaseRow {
            semver: version.into(),
            tag_oid: format!("tag-{version}"),
            commit_oid: format!("commit-{version}"),
            signer: Some("signer".into()),
            tagged_at: Some(1),
            pack_present: true,
        }
    }
    #[test]
    fn release_record_renders_result_claims_support_and_provenance() {
        use aos_release_format::digest::Sha256Digest;
        use aos_release_format::evidence::Outcome;
        use aos_release_format::qualification::claims::{
            AssuranceLevel, ClaimDisposition, ClaimOutcome,
        };
        use aos_release_format::record::{
            QualificationSummaryV1, ReleaseRecordV1, ReleaseSupportV1,
        };
        let record = ReleaseRecordV1 {
            schema_version: aos_release_format::record::RECORD_V1.into(),
            registry: "andyl/main".into(),
            release_id: "release-2026.9.1".into(),
            version: "2026.9.1".into(),
            train: "2026.9".into(),
            release_class: aos_release_format::plan::ReleaseClass::Stable,
            source_commit: "a".repeat(64),
            plan_digest: Sha256Digest::of_bytes(b"plan"),
            manifest_digest: Sha256Digest::of_bytes(b"manifest"),
            qualification: QualificationSummaryV1 {
                policy_id: "full-release-qualification".into(),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
                result: Outcome::Passed,
                qualified_at: "2026-09-05T12:00:00Z".into(),
                authority_id: "qualification-authority".into(),
                receipt_digest: Sha256Digest::of_bytes(b"receipt"),
                report_digest: Sha256Digest::of_bytes(b"report"),
                phase: None,
                claims: vec![ClaimOutcome {
                    case_id: "disk-x86_64-linux".into(),
                    claim_id: "disk-x86_64-linux-qualified".into(),
                    required_assurance: AssuranceLevel::A3,
                    achieved_assurance: AssuranceLevel::A2,
                    disposition: ClaimDisposition::Passed,
                    blocks_release: true,
                    environment_digest: None,
                }],
            },
            support: Some(ReleaseSupportV1 {
                kind: SupportKind::Lts,
                supported_until: Some("2028-09-30".into()),
            }),
            signed_qualification: "{}".into(),
        };
        let html = qualification_section(&record).into_string();
        assert!(html.contains("<strong class=\"ok\">Qualified</strong>"));
        assert!(html.contains("2026-09-05T12:00:00Z"));
        assert!(html.contains("<strong>2026.9 LTS</strong>"));
        assert!(html.contains("Until 2028-09-30"));
        assert!(html.contains("disk-x86_64-linux-qualified"));
        assert!(html.contains("<strong>A2</strong>"));
        assert!(html.contains("Blocks release"));
        assert!(html.contains("releases/stable/2026.9.1/release-record.json"));
    }
    #[test]
    fn prerelease_without_tagged_at_has_no_trailing_separator() {
        let mut rel = release("2026.9.0-rc.1");
        rel.tagged_at = None;
        let reg = RegistryRecord {
            id: 1,
            stable_id: "reg:01900000-0000-7000-8000-000000000001".into(),
            scope_key: "reg:01900000-0000-7000-8000-000000000001".into(),
            owner_scope_key: "instance".into(),
            slug: "org/main".into(),
            trust_keys: Vec::new(),
            require_signatures: false,
            org_id: None,
            project_path: String::new(),
            visibility: "public".into(),
            crawl_policy: "default".into(),
            llms_txt_body: None,
            resource_version: 1,
            updated_at: 1,
        };
        let context = ReleaseContext::select(vec![rel], None, Some("2026.9.0-rc.1"), false)
            .expect("release context");
        let html = release_page(
            &reg,
            None,
            &context,
            &ReleaseContents::default(),
            None,
            &[],
            None,
            Instant::now(),
            &SessionIndicator::default(),
        );
        assert!(html.contains("<p>Prerelease</p>"), "{html}");
        assert!(!html.contains("Prerelease ·"), "{html}");
    }
    #[test]
    fn stable_releases_compare_with_the_previous_stable_release() {
        let releases = ["2.0.0", "2.0.0-rc.1", "1.0.0"].map(release).to_vec();
        let context = ReleaseContext::select(releases, None, None, false).unwrap();
        assert_eq!(previous_release(&context, "2.0.0"), Some("1.0.0"));
        assert_eq!(previous_release(&context, "2.0.0-rc.1"), Some("1.0.0"));
        assert_eq!(previous_release(&context, "1.0.0"), None);
    }
}
