//! Upstream provider classification, GitHub URL/tag parsing, known-upstream
//! hints, and version scheme detection.

use anyhow::Result;

use crate::options::MaintainMigrateRisk;

use super::{
    ARCHIVE_SUFFIXES, DiscoverySpec, HelperKind, KnownUpstreamHint, MigrateOptions,
    ParsedUrlTemplate, SegmentPart, TemplateSegment,
};

pub(super) struct ClassifiedUpstream {
    pub(super) helper: HelperKind,
    pub(super) discovery: DiscoverySpec,
    pub(super) repology_hint: Option<&'static str>,
    pub(super) default_risk: MaintainMigrateRisk,
    pub(super) warnings: Vec<String>,
}

pub(super) fn classify_upstream(
    attr_name: &str,
    pname: &str,
    _version: &str,
    templates: &[ParsedUrlTemplate],
    homepage: Option<&str>,
    options: &MigrateOptions,
) -> Result<ClassifiedUpstream> {
    let mut warnings = Vec::new();
    let known = known_upstream_hint(attr_name).or_else(|| known_upstream_hint(pname));
    let default_risk = known
        .as_ref()
        .map_or(MaintainMigrateRisk::Normal, |hint| hint.default_risk);
    let repology_hint = known.as_ref().map(|hint| hint.repology);

    // 1. Primary URL is a GitHub release or tag archive -> `mkGithubUpstream`.
    if let Some(first) = templates.first()
        && let Some(gh) = detect_github_url(first)
    {
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkGithubUpstream,
            discovery: gh,
            repology_hint,
            default_risk,
            warnings,
        });
    }

    // 2. Non-GitHub primary URL, but a fallback mirror URL is GitHub -> `mkUpstream`
    //    with the discovered GitHub repository and exact URL list preserved!
    for template in templates.iter().skip(1) {
        if let Some(gh) = detect_github_url(template) {
            return Ok(ClassifiedUpstream {
                helper: HelperKind::MkUpstream,
                discovery: gh,
                repology_hint,
                default_risk,
                warnings,
            });
        }
    }

    // 3. Non-GitHub tarball matching a known core project -> `mkUpstream`.
    if let Some(hint) = known {
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkUpstream,
            discovery: hint.discovery,
            repology_hint: Some(hint.repology),
            default_risk: hint.default_risk,
            warnings,
        });
    }

    // 4. Non-GitHub tarball whose `meta.homepage` points to GitHub -> `mkUpstream`
    //    with a warning to confirm tagPrefix and provider.
    if let Some(repo) = homepage.and_then(extract_github_repo_from_homepage) {
        warnings.push(format!(
            "inferred GitHub discovery repository {repo:?} from meta.homepage; verify provider and tagPrefix"
        ));
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkUpstream,
            discovery: DiscoverySpec::GithubTags {
                repository: repo,
                tag_prefix: "v".to_string(),
            },
            repology_hint: None,
            default_risk,
            warnings,
        });
    }

    // 5. Generic non-GitHub tarball with no known GitHub repository -> emit a
    //    structured `mkUpstream` contract with an explicit placeholder and warning.
    let repology_note = if options.repology.is_some() {
        ""
    } else {
        " and verify advisors.repology.project"
    };
    warnings.push(format!(
        "non-GitHub source has no known direct discovery repository; replace placeholder discovery.primary.repository{repology_note} before running `aos maintain scan`"
    ));
    Ok(ClassifiedUpstream {
        helper: HelperKind::MkUpstream,
        discovery: DiscoverySpec::GithubTags {
            repository: format!("UPSTREAM-OWNER/{attr_name}"),
            tag_prefix: "v".to_string(),
        },
        repology_hint: None,
        default_risk,
        warnings,
    })
}

fn detect_github_url(template: &ParsedUrlTemplate) -> Option<DiscoverySpec> {
    if template.authority != "github.com" || template.path.len() < 4 {
        return None;
    }
    let TemplateSegment::Literal(owner) = template.path.first()? else {
        return None;
    };
    let TemplateSegment::Literal(repo) = template.path.get(1)? else {
        return None;
    };
    let repository = format!("{owner}/{repo}");

    match (template.path.get(2)?, template.path.get(3)?) {
        // github.com/<owner>/<repo>/releases/download/<tag>/<asset>
        (TemplateSegment::Literal(releases), TemplateSegment::Literal(download))
            if releases == "releases" && download == "download" =>
        {
            let tag_segment = template.path.get(4)?;
            let tag_prefix = extract_tag_prefix(tag_segment, false)?;
            Some(DiscoverySpec::GithubReleases {
                repository,
                tag_prefix,
            })
        }
        // github.com/<owner>/<repo>/archive/refs/tags/<tag>.tar.gz
        (TemplateSegment::Literal(archive), TemplateSegment::Literal(refs))
            if archive == "archive" && refs == "refs" =>
        {
            let TemplateSegment::Literal(tags) = template.path.get(4)? else {
                return None;
            };
            if tags != "tags" {
                return None;
            }
            let tag_segment = template.path.get(5)?;
            let tag_prefix = extract_tag_prefix(tag_segment, true)?;
            Some(DiscoverySpec::GithubTags {
                repository,
                tag_prefix,
            })
        }
        // github.com/<owner>/<repo>/archive/<tag>.tar.gz
        (TemplateSegment::Literal(archive), tag_segment) if archive == "archive" => {
            let tag_prefix = extract_tag_prefix(tag_segment, true)?;
            Some(DiscoverySpec::GithubTags {
                repository,
                tag_prefix,
            })
        }
        _ => None,
    }
}

fn extract_tag_prefix(segment: &TemplateSegment, strip_archive_suffix: bool) -> Option<String> {
    let TemplateSegment::Parts(parts) = segment else {
        return None;
    };
    match parts.as_slice() {
        [SegmentPart::ComparisonVersion] if !strip_archive_suffix => Some(String::new()),
        [SegmentPart::Literal(prefix), SegmentPart::ComparisonVersion] if !strip_archive_suffix => {
            Some(prefix.clone())
        }
        [SegmentPart::ComparisonVersion, SegmentPart::Literal(suffix)]
            if strip_archive_suffix && ARCHIVE_SUFFIXES.contains(&suffix.as_str()) =>
        {
            Some(String::new())
        }
        [
            SegmentPart::Literal(prefix),
            SegmentPart::ComparisonVersion,
            SegmentPart::Literal(suffix),
        ] if strip_archive_suffix && ARCHIVE_SUFFIXES.contains(&suffix.as_str()) => {
            Some(prefix.clone())
        }
        _ => None,
    }
}

fn extract_github_repo_from_homepage(homepage: &str) -> Option<String> {
    let stripped = homepage
        .strip_prefix("https://github.com/")
        .or_else(|| homepage.strip_prefix("http://github.com/"))?;
    let mut parts = stripped.split('/').filter(|part| !part.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?.trim_end_matches(".git");
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn known_upstream_hint(name: &str) -> Option<KnownUpstreamHint> {
    let hint = match name {
        "openssl" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "openssl/openssl".to_string(),
                tag_prefix: "openssl-".to_string(),
            },
            repology: "openssl",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "systemd" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "systemd/systemd".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "systemd",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "linux-pam" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "linux-pam/linux-pam".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "linux-pam",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "audit" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "linux-audit/audit-userspace".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "audit",
            default_risk: MaintainMigrateRisk::High,
        },
        "libselinux" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "SELinuxProject/selinux".to_string(),
                tag_prefix: String::new(),
            },
            repology: "libselinux",
            default_risk: MaintainMigrateRisk::High,
        },
        "libsepol" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "SELinuxProject/selinux".to_string(),
                tag_prefix: String::new(),
            },
            repology: "libsepol",
            default_risk: MaintainMigrateRisk::High,
        },
        "libcap-ng" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "stevegrubb/libcap-ng".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "libcap-ng",
            default_risk: MaintainMigrateRisk::High,
        },
        "tpm2-tss" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "tpm2-software/tpm2-tss".to_string(),
                tag_prefix: String::new(),
            },
            repology: "tpm2-tss",
            default_risk: MaintainMigrateRisk::High,
        },
        "libarchive" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "libarchive/libarchive".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "libarchive",
            default_risk: MaintainMigrateRisk::High,
        },
        "libssh2" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "libssh2/libssh2".to_string(),
                tag_prefix: "libssh2-".to_string(),
            },
            repology: "libssh2",
            default_risk: MaintainMigrateRisk::High,
        },
        "nginx" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "nginx/nginx".to_string(),
                tag_prefix: "release-".to_string(),
            },
            repology: "nginx",
            default_risk: MaintainMigrateRisk::High,
        },
        "rsync" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "RsyncProject/rsync".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "rsync",
            default_risk: MaintainMigrateRisk::High,
        },
        "zlib" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "madler/zlib".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "zlib",
            default_risk: MaintainMigrateRisk::Normal,
        },
        "go" => KnownUpstreamHint {
            discovery: DiscoverySpec::GoReleases,
            repology: "go",
            default_risk: MaintainMigrateRisk::High,
        },
        _ => return None,
    };
    Some(hint)
}

pub(super) fn classify_version(version: &str) -> (&'static str, Option<u64>) {
    let parts = version.split('.').collect::<Vec<_>>();
    let all_numeric = !parts.is_empty()
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));

    if all_numeric {
        let major = parts.first().and_then(|part| part.parse::<u64>().ok());
        if parts.len() == 3 && semver::Version::parse(version).is_ok() {
            return ("semver", major);
        }
        return ("numeric", major);
    }

    if let Ok(parsed) = semver::Version::parse(version) {
        return ("semver", Some(parsed.major));
    }

    let leading_digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    let major = (!leading_digits.is_empty())
        .then(|| leading_digits.parse::<u64>().ok())
        .flatten();
    ("provider", major)
}
