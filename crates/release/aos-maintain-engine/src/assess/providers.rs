//! Bounded upstream and advisory provider queries for local package assessments.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_advisory::osv::{OsvClient, OsvQueryItem};
use aos_assessment::model::{
    AdvisoryObservation, AdvisoryProvider, AdvisoryRecord, ObservationStatus, SecurityIdentity,
    SubjectDeclaration, Timestamp, UpstreamObservation,
};
use aos_assessment::providers::{
    MAX_PROVIDER_PAYLOAD_BYTES, parse_github_releases, parse_github_tags, parse_go_releases,
    parse_nvd_response, parse_osv_vuln,
};
use aos_package_maintenance::inventory::DiscoveryProvider;
use reqwest::header::{ACCEPT, AUTHORIZATION};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT_VALUE: &str =
    "aos-maintain-assess/0.1 (+https://github.com/andyl-technologies/aos/issues)";

pub(super) fn build_http_client() -> Result<reqwest::Client> {
    crate::http::same_origin_client(CONNECT_TIMEOUT, REQUEST_TIMEOUT)
        .context("initializing assessment HTTP client")
}

pub(super) async fn fetch_bounded_get(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> Result<Vec<u8>> {
    let mut req = client.get(url).header(ACCEPT, "application/json");
    if let Some(token) = bearer {
        req = req.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = req
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error from {url}"))?;
    crate::http::read_bounded_body(response, MAX_PROVIDER_PAYLOAD_BYTES, "provider response").await
}

pub(super) async fn fetch_upstream_observation(
    client: &reqwest::Client,
    github_token: Option<&str>,
    subject_ref: &str,
    component_name: &str,
    provider: &DiscoveryProvider,
    observed_at: Timestamp,
) -> UpstreamObservation {
    let (provider_name, result) = match provider {
        DiscoveryProvider::GithubReleases {
            repository,
            tag_prefix,
        } => {
            let url = format!("https://api.github.com/repos/{repository}/releases?per_page=50");
            let parsed = match fetch_bounded_get(client, &url, github_token).await {
                Ok(bytes) => parse_github_releases(&bytes, tag_prefix),
                Err(error) => Err(error),
            };
            ("github-releases", parsed)
        }
        DiscoveryProvider::GithubTags {
            repository,
            tag_prefix,
        } => {
            let url = format!("https://api.github.com/repos/{repository}/tags?per_page=50");
            let parsed = match fetch_bounded_get(client, &url, github_token).await {
                Ok(bytes) => parse_github_tags(&bytes, tag_prefix),
                Err(error) => Err(error),
            };
            ("github-tags", parsed)
        }
        DiscoveryProvider::GoReleases => {
            let url = "https://go.dev/dl/?mode=json&include=all";
            let parsed = match fetch_bounded_get(client, url, None).await {
                Ok(bytes) => parse_go_releases(&bytes),
                Err(error) => Err(error),
            };
            ("go-releases", parsed)
        }
        DiscoveryProvider::Repology { .. } => (
            "repology",
            Err(anyhow::anyhow!(
                "repology is advisory-only and not a primary upstream source"
            )),
        ),
    };

    match result {
        Ok(candidates) => UpstreamObservation {
            subject_ref: subject_ref.to_owned(),
            component_name: component_name.to_owned(),
            provider: provider_name.to_owned(),
            observed_at,
            status: ObservationStatus::Complete,
            candidates,
            diagnostic: None,
        },
        Err(error) => UpstreamObservation {
            subject_ref: subject_ref.to_owned(),
            component_name: component_name.to_owned(),
            provider: provider_name.to_owned(),
            observed_at,
            status: ObservationStatus::Failed,
            candidates: Vec::new(),
            diagnostic: Some(format!("{error:#}")),
        },
    }
}

pub(super) async fn fetch_advisories_for_subjects(
    client: &reqwest::Client,
    subjects: &[SubjectDeclaration],
    osv_base_url: &str,
    nvd_base_url: &str,
    observed_at: Timestamp,
) -> (Vec<AdvisoryObservation>, Vec<AdvisoryRecord>) {
    let mut observations = Vec::new();
    let mut records = Vec::new();
    let mut osv_queries = Vec::new();
    let mut osv_targets: Vec<(&str, &str)> = Vec::new();

    for subject in subjects {
        for component in &subject.components {
            let Some(security) = &component.security else {
                continue;
            };
            for identity in &security.identities {
                match identity {
                    SecurityIdentity::Ecosystem { ecosystem, name } => {
                        osv_queries.push(OsvQueryItem::by_ecosystem(
                            name.clone(),
                            Some(ecosystem.clone()),
                            component.current_version.clone(),
                        ));
                        osv_targets.push((subject.subject_ref.as_str(), component.name.as_str()));
                    }
                    SecurityIdentity::Purl { value } => {
                        let purl = if value.contains('@') {
                            value.clone()
                        } else {
                            format!("{value}@{}", component.current_version)
                        };
                        osv_queries.push(OsvQueryItem::by_purl(purl));
                        osv_targets.push((subject.subject_ref.as_str(), component.name.as_str()));
                    }
                    SecurityIdentity::Cpe { .. } => {
                        if let Some(prefix) = identity.cpe_prefix() {
                            let cpe = format!("{prefix}:*:*:*:*:*:*:*:*");
                            let url = format!("{nvd_base_url}?cpeName={cpe}");
                            match fetch_bounded_get(client, &url, None).await {
                                Ok(bytes) => match parse_nvd_response(&bytes) {
                                    Ok(nvd_records) => {
                                        records.extend(nvd_records);
                                        observations.push(AdvisoryObservation {
                                            subject_ref: subject.subject_ref.clone(),
                                            component_name: component.name.clone(),
                                            provider: AdvisoryProvider::Nvd,
                                            observed_at,
                                            status: ObservationStatus::Complete,
                                            diagnostic: None,
                                        });
                                    }
                                    Err(error) => {
                                        observations.push(AdvisoryObservation {
                                            subject_ref: subject.subject_ref.clone(),
                                            component_name: component.name.clone(),
                                            provider: AdvisoryProvider::Nvd,
                                            observed_at,
                                            status: ObservationStatus::Failed,
                                            diagnostic: Some(format!("{error:#}")),
                                        });
                                    }
                                },
                                Err(error) => {
                                    observations.push(AdvisoryObservation {
                                        subject_ref: subject.subject_ref.clone(),
                                        component_name: component.name.clone(),
                                        provider: AdvisoryProvider::Nvd,
                                        observed_at,
                                        status: ObservationStatus::Failed,
                                        diagnostic: Some(format!("{error:#}")),
                                    });
                                }
                            }
                        }
                    }
                    SecurityIdentity::Git { .. } | SecurityIdentity::Unmapped { .. } => {}
                }
            }
        }
    }

    if !osv_queries.is_empty() {
        let parsed_osv_url = url::Url::parse(osv_base_url)
            .with_context(|| format!("parsing OSV API base URL {osv_base_url:?}"));
        let osv_result = match parsed_osv_url {
            Ok(base_url) => {
                let osv = OsvClient::new(client.clone(), base_url)
                    .with_user_agent(USER_AGENT_VALUE)
                    .with_max_batch_response_bytes(MAX_PROVIDER_PAYLOAD_BYTES)
                    .with_max_vuln_response_bytes(MAX_PROVIDER_PAYLOAD_BYTES);
                osv.query_batch(&osv_queries)
                    .await
                    .map(|id_lists| (osv, id_lists))
            }
            Err(error) => Err(error),
        };

        match osv_result {
            Ok((osv, id_lists)) => {
                let unique_ids: BTreeSet<String> = id_lists.into_iter().flatten().collect();
                let mut all_vulns_ok = true;
                for vuln_id in unique_ids {
                    match osv
                        .fetch_vuln_bytes(&vuln_id)
                        .await
                        .and_then(|bytes| parse_osv_vuln(&bytes))
                    {
                        Ok(record) => records.push(record),
                        Err(_) => all_vulns_ok = false,
                    }
                }
                let status = if all_vulns_ok {
                    ObservationStatus::Complete
                } else {
                    ObservationStatus::Failed
                };
                for (subject_ref, comp_name) in osv_targets {
                    observations.push(AdvisoryObservation {
                        subject_ref: subject_ref.to_owned(),
                        component_name: comp_name.to_owned(),
                        provider: AdvisoryProvider::Osv,
                        observed_at,
                        status,
                        diagnostic: None,
                    });
                }
            }
            Err(error) => {
                for (subject_ref, comp_name) in osv_targets {
                    observations.push(AdvisoryObservation {
                        subject_ref: subject_ref.to_owned(),
                        component_name: comp_name.to_owned(),
                        provider: AdvisoryProvider::Osv,
                        observed_at,
                        status: ObservationStatus::Failed,
                        diagnostic: Some(format!("{error:#}")),
                    });
                }
            }
        }
    }

    (observations, records)
}
