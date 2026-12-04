//! Origin/redirect SSRF guards, bearer challenge parsing, and bounded HTTP helpers.

use super::*;

pub(super) fn normalized_scopes(scopes: &[String]) -> Result<Vec<String>> {
    ensure!(!scopes.is_empty(), "registry request requires a scope");
    let mut normalized = scopes.to_vec();
    for scope in &normalized {
        ensure!(
            !scope.is_empty()
                && scope.is_ascii()
                && !scope.bytes().any(|byte| byte.is_ascii_control()),
            "registry scope contains invalid bytes"
        );
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

pub(super) fn challenge_scope_is_subset(requested: &str, challenged: &str) -> bool {
    fn split(value: &str) -> Option<(RepositoryName, Vec<&str>)> {
        let mut parts = value.splitn(3, ':');
        let kind = parts.next()?;
        let name = parts.next()?;
        let mut actions = parts.next()?.split(',').collect::<Vec<_>>();
        if kind != "repository"
            || actions.is_empty()
            || actions.iter().any(|action| action.is_empty())
        {
            return None;
        }
        let repository = RepositoryName::parse(name).ok()?;
        actions.sort_unstable();
        actions.dedup();
        Some((repository, actions))
    }

    let Some((requested_repository, requested_actions)) = split(requested) else {
        return false;
    };
    let Some((challenged_repository, challenged_actions)) = split(challenged) else {
        return false;
    };
    requested_repository == challenged_repository
        && challenged_actions
            .iter()
            .all(|action| requested_actions.contains(action))
}

pub(super) fn bearer_header(token: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(&format!("Bearer {token}"))
        .context("bearer token contains invalid HTTP header bytes")
}

pub(super) fn validate_origin(origin: &Url, reference_authority: &str) -> Result<()> {
    ensure!(
        matches!(origin.scheme(), "http" | "https"),
        "registry origin must use HTTP or HTTPS"
    );
    ensure!(
        origin.username().is_empty() && origin.password().is_none(),
        "registry origin must not contain credentials"
    );
    ensure!(
        origin.path() == "/",
        "registry origin must be mounted at / for the /v2 API"
    );
    ensure!(
        origin.query().is_none() && origin.fragment().is_none(),
        "registry origin must not contain query or fragment data"
    );
    ensure!(
        origin_authority(origin)? == reference_authority,
        "registry origin authority does not match the image reference"
    );
    if origin.scheme() == "http" {
        ensure!(
            is_loopback(origin),
            "plaintext registry origins must be loopback"
        );
    }
    Ok(())
}

pub(super) fn origin_authority(origin: &Url) -> Result<String> {
    let host = origin.host().context("registry origin lacks a host")?;
    let host = match host {
        Host::Ipv6(address) => format!("[{address}]"),
        Host::Ipv4(address) => address.to_string(),
        Host::Domain(domain) => domain.to_ascii_lowercase(),
    };
    Ok(match origin.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

pub(super) fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

pub(super) fn validate_remote_endpoint(url: &Url, allowed: Option<&Url>) -> Result<()> {
    if allowed.is_some_and(|allowed| same_authority(url, allowed)) {
        return Ok(());
    }
    match url.host().context("remote endpoint lacks a host")? {
        Host::Ipv4(address) => validate_remote_ip(IpAddr::V4(address))?,
        Host::Ipv6(address) => validate_remote_ip(IpAddr::V6(address))?,
        Host::Domain(domain) => ensure!(
            !domain.eq_ignore_ascii_case("localhost")
                && !domain.to_ascii_lowercase().ends_with(".localhost"),
            "remote endpoint uses a loopback host name"
        ),
    }
    Ok(())
}

pub(super) async fn external_client(url: &Url, cancellation: &CancellationToken) -> Result<reqwest::Client> {
    validate_remote_endpoint(url, None)?;
    let Some(Host::Domain(domain)) = url.host() else {
        return build_http_client(None);
    };
    let port = url
        .port_or_known_default()
        .context("remote endpoint lacks a known port")?;
    let addresses = tokio::select! {
        () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
        addresses = tokio::net::lookup_host((domain, port)) => {
            addresses.context("resolving remote OCI endpoint")?.collect::<Vec<_>>()
        }
    };
    ensure!(!addresses.is_empty(), "remote OCI endpoint did not resolve");
    for address in &addresses {
        validate_remote_ip(address.ip())?;
    }
    build_http_client(Some((domain, &addresses)))
}

pub(super) fn build_http_client(resolution: Option<(&str, &[SocketAddr])>) -> Result<reqwest::Client> {
    let mut config = aos_transfer::http_client::HttpClientConfig::default()
        .with_user_agent(concat!("aos-oci/", env!("CARGO_PKG_VERSION")))
        .with_redirect_policy(aos_transfer::http_client::RedirectPolicy::None)
        .with_connect_timeout(Duration::from_secs(10))
        .with_read_timeout(None)
        .with_timeout(Some(Duration::from_secs(5 * 60)));
    if let Some((domain, addresses)) = resolution {
        config = config.with_resolve_to_addrs(domain, addresses);
    }
    aos_transfer::http_client::build_client(&config).context("building confined OCI HTTP client")
}

pub(super) fn validate_remote_ip(address: IpAddr) -> Result<()> {
    let allowed = match address {
        IpAddr::V4(address) => aos_core::net::is_global_ipv4(address),
        IpAddr::V6(address) => aos_core::net::is_global_ipv6(address),
    };
    ensure!(
        allowed,
        "remote endpoint resolves to a local or non-routable address"
    );
    Ok(())
}

pub(super) fn validate_blob_redirect(origin: &Url, redirect: &Url) -> Result<()> {
    ensure!(
        redirect.username().is_empty() && redirect.password().is_none(),
        "blob redirect contains credentials"
    );
    ensure!(
        redirect.fragment().is_none(),
        "blob redirect contains a fragment"
    );
    if origin.scheme() == "https" {
        ensure!(
            redirect.scheme() == "https",
            "blob redirect would downgrade HTTPS"
        );
    } else {
        ensure!(
            same_authority(origin, redirect),
            "loopback HTTP registry cannot redirect blob requests cross-origin"
        );
    }
    validate_remote_endpoint(redirect, Some(origin))
}

pub(super) fn validate_bearer_realm(origin: &Url, realm: &Url) -> Result<()> {
    if realm.scheme() == "http" {
        ensure!(
            origin.scheme() == "http" && is_loopback(origin) && same_authority(realm, origin),
            "plaintext Bearer realm must match the loopback registry origin"
        );
        return Ok(());
    }
    ensure!(
        realm.scheme() == "https",
        "Bearer realm must use HTTP or HTTPS"
    );
    validate_remote_endpoint(realm, Some(origin))
}

pub(super) fn same_authority(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host() == right.host()
        && left.port_or_known_default() == right.port_or_known_default()
}

pub(super) fn parse_bearer_challenge(value: &str) -> Result<BTreeMap<String, String>> {
    let (scheme, parameters) = value
        .split_once(' ')
        .context("registry authentication challenge is malformed")?;
    ensure!(
        scheme.eq_ignore_ascii_case("Bearer"),
        "registry authentication challenge is not Bearer"
    );
    let mut result = BTreeMap::new();
    let mut cursor = parameters.trim();
    while !cursor.is_empty() {
        let equals = cursor
            .find('=')
            .context("malformed Bearer challenge parameter")?;
        let key = cursor[..equals].trim().to_ascii_lowercase();
        ensure!(
            !key.is_empty(),
            "Bearer challenge has an empty parameter name"
        );
        let rest = cursor[equals + 1..].trim_start();
        ensure!(
            rest.starts_with('"'),
            "Bearer challenge values must be quoted"
        );
        let (value, consumed) = parse_quoted(rest)?;
        ensure!(
            result.insert(key, value).is_none(),
            "Bearer challenge repeats a parameter"
        );
        cursor = rest[consumed..].trim_start();
        if cursor.is_empty() {
            break;
        }
        cursor = cursor
            .strip_prefix(',')
            .context("Bearer challenge parameters must be comma-separated")?
            .trim_start();
    }
    Ok(result)
}

pub(super) fn parse_quoted(value: &str) -> Result<(String, usize)> {
    let mut output = String::new();
    let mut escaped = false;
    for (index, character) in value[1..].char_indices() {
        if escaped {
            ensure!(
                matches!(character, '"' | '\\'),
                "unsupported Bearer challenge escape"
            );
            output.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            return Ok((output, index + 2));
        } else {
            ensure!(
                !character.is_control(),
                "Bearer challenge contains a control character"
            );
            output.push(character);
        }
    }
    bail!("unterminated Bearer challenge value")
}

pub(super) fn header(name: &'static str, value: &str) -> Result<(HeaderName, HeaderValue)> {
    Ok((
        HeaderName::from_static(name),
        HeaderValue::from_str(value).with_context(|| format!("invalid {name} header value"))?,
    ))
}

pub(super) fn emit(events: &Option<UnboundedSender<TransferEvent>>, event: TransferEvent) {
    if let Some(events) = events {
        let _ = events.send(event);
    }
}

pub(super) fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() {
        bail!("OCI transfer cancelled");
    }
    Ok(())
}

pub(super) async fn read_bounded_body(
    response: Response,
    limit: usize,
    cancellation: &CancellationToken,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        ensure!(
            length <= u64::try_from(limit).context("response limit conversion")?,
            "{label} is oversized"
        );
    }
    let mut bytes =
        Vec::with_capacity(response.content_length().unwrap_or(0).min(limit as u64) as usize);
    let mut stream = response.bytes_stream();
    loop {
        let next = tokio::select! {
            () = cancellation.cancelled() => bail!("OCI transfer cancelled"),
            next = stream.next() => next,
        };
        let Some(chunk) = next else { break };
        let chunk = chunk.with_context(|| format!("reading {label}"))?;
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= limit,
            "{label} is oversized"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) fn repository_path(reference: &RegistryReference) -> String {
    reference.repository().to_string()
}

pub(super) fn check_response(response: &Response, expected: &[StatusCode], operation: &str) -> Result<()> {
    ensure!(
        expected.contains(&response.status()),
        "{operation} failed with HTTP {}",
        response.status()
    );
    Ok(())
}

pub(super) fn resolve_location(base: &Url, response: &Response) -> Result<Url> {
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .context("registry upload response lacks Location")?
        .to_str()
        .context("registry upload Location is not ASCII")?;
    base.join(location)
        .context("resolving registry upload Location")
}

pub(super) fn build_headers(values: impl IntoIterator<Item = (HeaderName, HeaderValue)>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.extend(values);
    headers
}

