//! DNS-over-JSON measurement helpers and identity-domain TXT challenge verification.

use std::sync::Arc;

use anyhow::{Context as _, Result};

use crate::web::console::ports::HttpClient;

use super::DomainProbeResult;
use super::tls_probe::{DnsJsonResponse, DnsProbeRecord, DomainTlsProbeVerifier};

#[allow(clippy::too_many_arguments)]
pub(super) async fn measure_domain_once(
    http: &dyn HttpClient,
    tls_verifier: &DomainTlsProbeVerifier,
    hostname: &str,
    nonce: &str,
    endpoint_id: &str,
    endpoint_generation: i64,
    signing_identity: &aos_hub_db::db::EndpointProbeSigningIdentity,
    dns_json_endpoint: &str,
    probe_location: &str,
) -> Result<DomainProbeResult> {
    let mut tls_url = url::Url::parse(&format!("https://{hostname}/.well-known/aos-domain-probe"))?;
    tls_url.query_pairs_mut().append_pair("nonce", nonce);
    let (a, aaaa, cname, tls) = futures_util::join!(
        dns_answers(http, dns_json_endpoint, hostname, "A"),
        dns_answers(http, dns_json_endpoint, hostname, "AAAA"),
        dns_answers(http, dns_json_endpoint, hostname, "CNAME"),
        http.probe_https(tls_url.as_str()),
    );
    let mut dns_records = Vec::new();
    let mut successful_dns_queries = 0usize;
    for (record_type, result) in [("A", a), ("AAAA", aaaa), ("CNAME", cname)] {
        match result {
            Ok(answers) => {
                successful_dns_queries += 1;
                dns_records.extend(answers);
            }
            Err(error) => tracing::warn!(
                %hostname,
                %record_type,
                error = %crate::jobs::redacted_operation_failure(&format!("{error:#}")),
                "domain DNS probe attempt failed"
            ),
        }
    }
    if successful_dns_queries == 0 {
        anyhow::bail!("all DNS measurements failed for {hostname}");
    }
    dns_records.sort();
    dns_records.dedup();
    let tls_body = tls.context("TLS identity proof failed")?;
    let now = aos_hub_model::clock::now_unix_secs();
    let tls = tls_verifier.verify(
        &tls_body,
        nonce,
        hostname,
        endpoint_id,
        endpoint_generation,
        signing_identity,
        now,
    )?;
    Ok(DomainProbeResult {
        dns_records,
        tls_handshake_valid: true,
        responder_endpoint_id: tls.endpoint_id,
        responder_endpoint_generation: tls.endpoint_generation,
        responder_key_identity_sha256: tls.responder_key_identity_sha256,
        observed_at: now,
        probe_location: probe_location.to_string(),
    })
}

async fn dns_answers(
    http: &dyn HttpClient,
    endpoint: &str,
    hostname: &str,
    record_type: &str,
) -> Result<Vec<DnsProbeRecord>> {
    let mut url = url::Url::parse(endpoint)?;
    url.query_pairs_mut()
        .append_pair("name", hostname)
        .append_pair("type", record_type);
    let body = http.get(url.as_str()).await?;
    let response: DnsJsonResponse = serde_json::from_slice(&body)
        .with_context(|| format!("decoding {record_type} DNS response"))?;
    if response.status != 0 && response.status != 3 {
        anyhow::bail!(
            "DNS {record_type} query returned status {}",
            response.status
        );
    }
    let expected_type = match record_type {
        "A" => 1,
        "CNAME" => 5,
        "AAAA" => 28,
        _ => anyhow::bail!("unsupported DNS record type"),
    };
    let canonical_hostname = aos_hub_db::db::canonical_delivery_hostname(hostname)?;
    response
        .answer
        .into_iter()
        .filter(|answer| answer.record_type == expected_type)
        .map(|answer| {
            let owner =
                aos_hub_db::db::canonical_delivery_hostname(answer.name.trim_end_matches('.'))?;
            anyhow::ensure!(
                owner == canonical_hostname,
                "DNS answer owner does not match query"
            );
            let target = match expected_type {
                1 => answer
                    .data
                    .parse::<std::net::Ipv4Addr>()
                    .context("invalid A answer")?
                    .to_string(),
                28 => answer
                    .data
                    .parse::<std::net::Ipv6Addr>()
                    .context("invalid AAAA answer")?
                    .to_string(),
                5 => {
                    aos_hub_db::db::canonical_delivery_hostname(answer.data.trim_end_matches('.'))?
                }
                _ => unreachable!(),
            };
            Ok(DnsProbeRecord {
                owner,
                record_type: record_type.to_owned(),
                target,
            })
        })
        .collect()
}

/// Resolves organization-domain ownership challenges through a DNS JSON endpoint.
pub struct DnsJsonIdentityDomainVerifier {
    http: Arc<dyn HttpClient>,
    endpoint: String,
}

impl DnsJsonIdentityDomainVerifier {
    /// Constructs a verifier over the runtime's hardened outbound HTTP client.
    #[must_use]
    pub fn new(http: Arc<dyn HttpClient>, endpoint: String) -> Self {
        Self { http, endpoint }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl IdentityDomainVerifier for DnsJsonIdentityDomainVerifier {
    async fn challenge_is_published(&self, domain: &str, challenge: &str) -> Result<bool> {
        let mut url = url::Url::parse(&self.endpoint)?;
        url.query_pairs_mut()
            .append_pair("name", domain)
            .append_pair("type", "TXT");
        let body = self.http.get(url.as_str()).await?;
        let response: DnsJsonResponse =
            serde_json::from_slice(&body).context("decoding TXT DNS response")?;
        if response.status != 0 && response.status != 3 {
            anyhow::bail!("DNS TXT query returned status {}", response.status);
        }
        let canonical_domain = aos_hub_db::db::canonical_delivery_hostname(domain)?;
        for answer in response.answer {
            if answer.record_type != 16 {
                continue;
            }
            let owner =
                aos_hub_db::db::canonical_delivery_hostname(answer.name.trim_end_matches('.'))?;
            if owner == canonical_domain && dns_txt_value(&answer.data)? == challenge {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Verifies a reviewed organization-domain ownership challenge.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait IdentityDomainVerifier: aos_hub_db::backend::BackendBounds {
    /// Returns whether the exact TXT challenge is published at the exact domain.
    ///
    /// # Errors
    ///
    /// Returns an error when DNS cannot be queried or its response is malformed.
    async fn challenge_is_published(&self, domain: &str, challenge: &str) -> Result<bool>;
}

pub(super) fn dns_txt_value(encoded: &str) -> Result<String> {
    let encoded = encoded.trim();
    if !encoded.starts_with('"') {
        return Ok(encoded.to_string());
    }
    let mut value = String::new();
    for segment in serde_json::Deserializer::from_str(encoded).into_iter::<String>() {
        value.push_str(&segment.context("decoding DNS TXT segment")?);
    }
    Ok(value)
}

pub(super) fn dns_target_eq(observed: &str, desired: &str) -> bool {
    match (
        observed.trim().parse::<std::net::IpAddr>(),
        desired.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(observed), Ok(desired)) => observed == desired,
        (Err(_), Err(_)) => {
            aos_hub_db::db::canonical_delivery_hostname(observed.trim_end_matches('.')).ok()
                == aos_hub_db::db::canonical_delivery_hostname(desired.trim_end_matches('.')).ok()
        }
        _ => false,
    }
}
