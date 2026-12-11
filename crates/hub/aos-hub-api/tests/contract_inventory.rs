//! Verifies canonical Hub RPC metadata, capability classification, and browser coverage.
//!
//! Repository consistency is tested here so generating portable API bindings
//! never depends on application implementation source or design-document manifests.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

type BuildResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct BuildFailure(String);

impl fmt::Display for BuildFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for BuildFailure {}

fn failure(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(BuildFailure(message.into()))
}

fn manifest_dir() -> BuildResult<PathBuf> {
    // A shared target directory can reuse this executable in another checkout.
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| failure("contract validation: CARGO_MANIFEST_DIR is not set"))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ConnectMethod {
    path: String,
    service: String,
    method: String,
    input_type: String,
    output_type: String,
    input_fields: Vec<String>,
}

fn generated_methods() -> Vec<ConnectMethod> {
    let mut methods = aos_hub_api::EXPECTED_CONNECT_METHODS
        .iter()
        .map(|method| ConnectMethod {
            path: method.path.to_owned(),
            service: method.service.to_owned(),
            method: method.method.to_owned(),
            input_type: method.input_type.to_owned(),
            output_type: method.output_type.to_owned(),
            input_fields: method
                .input_fields
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
        })
        .collect::<Vec<_>>();
    methods.sort();
    methods
}

#[test]
fn checked_api_manifest_matches_generated_descriptor() -> BuildResult<()> {
    verify_checked_api_manifest(&generated_methods())
}

#[test]
fn capability_manifest_covers_descriptor_and_browser_operations() -> BuildResult<()> {
    verify_checked_capability_manifest(&generated_methods())
}

#[test]
fn browser_rpc_call_sites_match_descriptor_message_types() -> BuildResult<()> {
    let methods = generated_methods();
    let method_by_constant = descriptor_map_by_constant(&methods);
    let root = manifest_dir()?.join("../aos-hub-console/src");
    let mut paths = Vec::new();
    collect_rust_sources(&root, &mut paths)?;
    paths.sort();

    let mut verified_sites = 0usize;
    let mut mismatches = Vec::new();
    for path in paths {
        let relative = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let source = std::fs::read_to_string(&path)?;
        verified_sites += verify_rpc_call_sites_in_source(
            &relative,
            &source,
            &method_by_constant,
            &mut mismatches,
        );
    }

    if !mismatches.is_empty() {
        return Err(failure(format!(
            "browser RPC call sites disagree with protobuf descriptors:\n{}",
            mismatches.join("\n")
        )));
    }
    if verified_sites < 100 {
        return Err(failure(format!(
            "expected at least 100 verified browser RPC call sites, found {verified_sites}"
        )));
    }
    Ok(())
}

#[test]
fn browser_rpc_type_contract_scanner_rejects_mismatches_and_untyped_json() {
    let methods = generated_methods();
    let method_by_constant = descriptor_map_by_constant(&methods);

    let bad_value_resp = r#"
        client.call::<_, serde_json::Value>(
            aos_hub_api::TOPOLOGY_SERVICE_PROMOTE_PLACEMENT_PATH,
            &reviewed.topology_apply(),
        ).await
    "#;
    let mut mismatches = Vec::new();
    verify_rpc_call_sites_in_source(
        "synthetic_value.rs",
        bad_value_resp,
        &method_by_constant,
        &mut mismatches,
    );
    assert!(
        mismatches
            .iter()
            .any(|msg| msg.contains("serde_json::Value")),
        "expected Value rejection, got {mismatches:?}"
    );

    let bad_req_and_resp = r#"
        client.call::<aos_hub_api::GetRegistryRequest, aos_hub_api::EndpointResponse>(
            aos_hub_api::DOMAIN_SERVICE_VERIFY_DOMAIN_PATH,
            &aos_hub_api::GetRegistryRequest { slug: String::new() },
        ).await
    "#;
    let mut mismatches = Vec::new();
    verify_rpc_call_sites_in_source(
        "synthetic_mismatch.rs",
        bad_req_and_resp,
        &method_by_constant,
        &mut mismatches,
    );
    assert!(
        mismatches.len() >= 2,
        "expected both request and response mismatches, got {mismatches:?}"
    );

    let valid_call = r#"
        client.call::<_, aos_hub_api::OperationResponse>(
            aos_hub_api::DOMAIN_SERVICE_VERIFY_DOMAIN_PATH,
            &reviewed.topology_apply(),
        ).await;
        PlanState::from_signals(p, e, b).apply_topology::<aos_hub_api::InstanceOciRouteResponse>(
            client,
            aos_hub_api::INSTANCE_SERVICE_CREATE_INSTANCE_OCI_ROUTE_PATH,
        );
    "#;
    let mut mismatches = Vec::new();
    let count = verify_rpc_call_sites_in_source(
        "synthetic_valid.rs",
        valid_call,
        &method_by_constant,
        &mut mismatches,
    );
    assert_eq!(mismatches, Vec::<String>::new());
    assert_eq!(count, 2);
}

#[test]
fn browser_coverage_requires_executable_identifiers() {
    let identifier = "SERVICE_METHOD_PATH";
    for source in [
        "// SERVICE_METHOD_PATH",
        "/* SERVICE_METHOD_PATH */",
        "/* nested /* SERVICE_METHOD_PATH */ comment */",
        r####""SERVICE_METHOD_PATH""####,
        r####"r###"SERVICE_METHOD_PATH"###"####,
        r####"br#"SERVICE_METHOD_PATH"#"####,
        r####"b"SERVICE_METHOD_PATH""####,
        "SERVICE_METHOD_PATH_EXTRA",
    ] {
        assert!(
            !rust_identifier_is_used(source, identifier),
            "accepted {source}"
        );
    }
    assert!(rust_identifier_is_used(
        "call(SERVICE_METHOD_PATH)",
        identifier
    ));
}

/// Converts a protobuf CamelCase name to one collision-resistant Rust constant.
fn rust_constant_identifier(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    let mut identifier = String::with_capacity(value.len() + 8);
    for (index, character) in characters.iter().copied().enumerate() {
        let previous = index.checked_sub(1).and_then(|index| characters.get(index));
        let next = characters.get(index + 1);
        let starts_word = character.is_ascii_uppercase()
            && previous.is_some_and(|previous| {
                previous.is_ascii_lowercase()
                    || previous.is_ascii_digit()
                    || (previous.is_ascii_uppercase()
                        && next.is_some_and(|next| next.is_ascii_lowercase()))
            });
        if starts_word && !identifier.ends_with('_') {
            identifier.push('_');
        }
        identifier.push(character.to_ascii_uppercase());
    }
    identifier
}

fn verify_checked_api_manifest(generated: &[ConnectMethod]) -> BuildResult<()> {
    let manifest_path = manifest_dir()?.join("contracts/hub-api-manifest-v1.json");

    let manifest_source = std::fs::read_to_string(&manifest_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_source)?;
    if manifest
        .get("manifest_version")
        .and_then(serde_json::Value::as_str)
        != Some("aos.hub.api/v1")
    {
        return Err(failure("unexpected checked Hub API manifest version"));
    }
    let methods = manifest
        .get("methods")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| failure("checked Hub API manifest has no methods array"))?;
    let mut checked = Vec::with_capacity(methods.len());
    let mut seen = BTreeSet::new();
    for method in methods {
        let path = checked_string(method, "path")?;
        let path = format!("/{}", path.trim_start_matches('/'));
        if !seen.insert(path.clone()) {
            return Err(failure(format!("duplicate checked Hub API path {path}")));
        }
        let (qualified_service, method_name) = path
            .strip_prefix("/aos.hub.v1.")
            .and_then(|suffix| suffix.split_once('/'))
            .ok_or_else(|| failure(format!("malformed checked Hub API path {path}")))?;
        let service = checked_string(method, "service")?;
        let declared_method = checked_string(method, "method")?;
        if qualified_service != service || method_name != declared_method {
            return Err(failure(format!(
                "checked Hub API path fields disagree for {path}"
            )));
        }
        checked.push(ConnectMethod {
            path: path.clone(),
            service: service.to_owned(),
            method: declared_method.to_owned(),
            input_type: format!(".aos.hub.v1.{}", checked_string(method, "request")?),
            output_type: format!(".aos.hub.v1.{}", checked_string(method, "response")?),
            input_fields: generated
                .iter()
                .find(|generated_method| generated_method.path == path)
                .map(|generated_method| generated_method.input_fields.clone())
                .ok_or_else(|| failure(format!("checked Hub API path {path} is not generated")))?,
        });
    }
    checked.sort();
    if checked != generated {
        return Err(failure(
            "checked Hub API manifest does not exactly match descriptor metadata",
        ));
    }
    Ok(())
}

fn verify_checked_capability_manifest(generated: &[ConnectMethod]) -> BuildResult<()> {
    let manifest_path = manifest_dir()?.join("contracts/hub-control-plane-capabilities-v1.json");

    let manifest_source = std::fs::read_to_string(&manifest_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_source)?;
    if manifest
        .get("manifest_version")
        .and_then(serde_json::Value::as_str)
        != Some("aos.hub.capabilities/v1")
    {
        return Err(failure(
            "unexpected checked Hub capability manifest version",
        ));
    }

    verify_http_capabilities(&manifest)?;
    let console_source = checked_console_source()?;
    let services = checked_array(&manifest, "services")?;
    let mut classified = BTreeSet::new();
    let mut service_names = BTreeSet::new();
    for service in services {
        let service_name = checked_string(service, "service")?;
        if !service_names.insert(service_name) {
            return Err(failure(format!(
                "duplicate checked Hub capability service {service_name}"
            )));
        }
        let audience = checked_string(service, "audience")?;
        if !matches!(audience, "end-user" | "public" | "operator" | "controller") {
            return Err(failure(format!(
                "invalid capability audience {audience:?} for {service_name}"
            )));
        }

        let cli_families = checked_array(service, "cli_families")?;
        let web_workflows = checked_array(service, "web_workflows")?;
        if matches!(audience, "end-user" | "public")
            && (cli_families.is_empty() || web_workflows.is_empty())
        {
            return Err(failure(format!(
                "public capability service {service_name} requires CLI and Web owners"
            )));
        }
        if matches!(audience, "operator" | "controller") {
            if !cli_families.is_empty() || !web_workflows.is_empty() {
                return Err(failure(format!(
                    "excluded capability service {service_name} declares an end-user owner"
                )));
            }
            let exclusion = checked_string(service, "exclusion")?;
            if exclusion.trim().is_empty() {
                return Err(failure(format!(
                    "excluded capability service {service_name} has no reason"
                )));
            }
        }
        verify_string_array(cli_families, &format!("{service_name} CLI family"))?;
        verify_string_array(web_workflows, &format!("{service_name} Web workflow"))?;

        let methods = checked_array(service, "methods")?;
        if methods.is_empty() {
            return Err(failure(format!(
                "capability service {service_name} has no methods"
            )));
        }
        let mut service_methods = BTreeSet::new();
        for method in methods {
            let method_name = method.as_str().ok_or_else(|| {
                failure(format!(
                    "capability service {service_name} has a non-string method"
                ))
            })?;
            if !service_methods.insert(method_name) {
                return Err(failure(format!(
                    "duplicate capability method {service_name}/{method_name}"
                )));
            }
            if !classified.insert((service_name, method_name)) {
                return Err(failure(format!(
                    "capability method {service_name}/{method_name} is classified twice"
                )));
            }
        }
        for method_name in &service_methods {
            if let Some(default_apply_name) = method_name.strip_prefix("Plan") {
                let apply_name = match (service_name, *method_name) {
                    ("ContainerService", "PlanContainerRegistryPurgeFence") => {
                        "ApplyContainerRegistryPurgeFence"
                    }
                    ("DeliveryService", "PlanDeliveryDestination") => "ApplyDeliveryDestination",
                    _ => default_apply_name,
                };
                if !service_methods.contains(apply_name) {
                    return Err(failure(format!(
                        "planned capability {service_name}/{method_name} has no {apply_name} apply method"
                    )));
                }
            }
        }
        if matches!(audience, "end-user" | "public") {
            verify_web_method_coverage(service, service_name, &service_methods, &console_source)?;
        }
    }

    let generated = generated
        .iter()
        .map(|method| (method.service.as_str(), method.method.as_str()))
        .collect::<BTreeSet<_>>();
    if classified != generated {
        let missing = generated.difference(&classified).collect::<Vec<_>>();
        let extra = classified.difference(&generated).collect::<Vec<_>>();
        return Err(failure(format!(
            "checked Hub capability manifest differs from the descriptor; missing {missing:?}, extra {extra:?}"
        )));
    }
    Ok(())
}

fn checked_console_source() -> BuildResult<String> {
    let root = manifest_dir()?.join("../aos-hub-console/src");
    let mut paths = Vec::new();
    collect_rust_sources(&root, &mut paths)?;
    paths.sort();

    let mut source = String::new();
    for path in paths {
        source.push_str(&std::fs::read_to_string(path)?);
        source.push('\n');
    }
    Ok(source)
}

fn collect_rust_sources(directory: &Path, paths: &mut Vec<PathBuf>) -> BuildResult<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_rust_sources(&path, paths)?;
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            paths.push(path);
        }
    }
    Ok(())
}

fn verify_web_method_coverage(
    service: &serde_json::Value,
    service_name: &str,
    methods: &BTreeSet<&str>,
    console_source: &str,
) -> BuildResult<()> {
    let exceptions = service
        .get("web_method_exceptions")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut exception_methods = BTreeSet::new();
    for exception in exceptions {
        let method = checked_string(exception, "method")?;
        let reason = checked_string(exception, "reason")?;
        if reason.trim().is_empty()
            || !methods.contains(method)
            || !exception_methods.insert(method)
        {
            return Err(failure(format!(
                "invalid Web method exception for {service_name}/{method}"
            )));
        }
    }

    for method in methods {
        let constant = rust_constant_identifier(&format!("{service_name}_{method}_PATH"));
        let is_used = rust_identifier_is_used(console_source, &constant);
        let is_excepted = exception_methods.contains(method);
        match (is_used, is_excepted) {
            (false, false) => {
                return Err(failure(format!(
                    "end-user capability {service_name}/{method} has no browser client call or documented Web exception"
                )));
            }
            (true, true) => {
                return Err(failure(format!(
                    "stale Web method exception for {service_name}/{method}"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns whether Rust source uses `identifier` outside comments and literals.
///
/// This intentionally implements only the lexical boundary needed by the
/// capability gate. It rejects identifiers mentioned in documentation,
/// comments, ordinary strings, raw strings, and byte strings so prose cannot
/// satisfy Web method coverage.
fn rust_identifier_is_used(source: &str, identifier: &str) -> bool {
    RustCode::new(source).any(|token| token == identifier)
}

struct RustCode<'a> {
    source: &'a [u8],
    offset: usize,
}

impl<'a> RustCode<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source: source.as_bytes(),
            offset: 0,
        }
    }

    fn skip_quoted(&mut self, quote: u8) {
        self.offset += 1;
        while self.offset < self.source.len() {
            match self.source[self.offset] {
                b'\\' => self.offset = (self.offset + 2).min(self.source.len()),
                byte if byte == quote => {
                    self.offset += 1;
                    return;
                }
                _ => self.offset += 1,
            }
        }
    }

    fn skip_raw_string(&mut self) -> bool {
        let start = self.offset;
        if self.source.get(self.offset) == Some(&b'b') {
            self.offset += 1;
        }
        if self.source.get(self.offset) != Some(&b'r') {
            self.offset = start;
            return false;
        }
        self.offset += 1;
        let hashes = self.source[self.offset..]
            .iter()
            .take_while(|byte| **byte == b'#')
            .count();
        self.offset += hashes;
        if self.source.get(self.offset) != Some(&b'"') {
            self.offset = start;
            return false;
        }
        self.offset += 1;
        while self.offset < self.source.len() {
            if self.source[self.offset] == b'"'
                && self
                    .source
                    .get(self.offset + 1..self.offset + 1 + hashes)
                    .is_some_and(|suffix| suffix.iter().all(|byte| *byte == b'#'))
            {
                self.offset += 1 + hashes;
                return true;
            }
            self.offset += 1;
        }
        true
    }
}

impl<'a> Iterator for RustCode<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        while self.offset < self.source.len() {
            if self.source[self.offset..].starts_with(b"//") {
                self.offset += self.source[self.offset..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .unwrap_or(self.source.len() - self.offset);
                continue;
            }
            if self.source[self.offset..].starts_with(b"/*") {
                let mut depth = 1_u32;
                self.offset += 2;
                while self.offset < self.source.len() && depth > 0 {
                    if self.source[self.offset..].starts_with(b"/*") {
                        depth += 1;
                        self.offset += 2;
                    } else if self.source[self.offset..].starts_with(b"*/") {
                        depth -= 1;
                        self.offset += 2;
                    } else {
                        self.offset += 1;
                    }
                }
                continue;
            }
            if self.skip_raw_string() {
                continue;
            }
            if self.source[self.offset] == b'"' {
                let quote = self.source[self.offset];
                self.skip_quoted(quote);
                continue;
            }
            if self.source[self.offset].is_ascii_alphabetic() || self.source[self.offset] == b'_' {
                let start = self.offset;
                self.offset += 1;
                while self.offset < self.source.len()
                    && (self.source[self.offset].is_ascii_alphanumeric()
                        || self.source[self.offset] == b'_')
                {
                    self.offset += 1;
                }
                return std::str::from_utf8(&self.source[start..self.offset]).ok();
            }
            self.offset += 1;
        }
        None
    }
}

fn verify_http_capabilities(manifest: &serde_json::Value) -> BuildResult<()> {
    let capabilities = checked_array(manifest, "http_capabilities")?;
    let mut ids = BTreeSet::new();
    let mut routes = BTreeSet::new();
    for capability in capabilities {
        let id = checked_string(capability, "id")?;
        if !ids.insert(id) {
            return Err(failure(format!("duplicate HTTP capability id {id}")));
        }
        let method = checked_string(capability, "method")?;
        if !matches!(method, "GET" | "HEAD" | "POST" | "DELETE" | "PATCH" | "PUT") {
            return Err(failure(format!(
                "HTTP capability {id} has unsupported method {method}"
            )));
        }
        let path = checked_string(capability, "path")?;
        if !path.starts_with('/') || !routes.insert((method, path)) {
            return Err(failure(format!(
                "HTTP capability {id} has an invalid or duplicate route"
            )));
        }
        verify_string_array(
            checked_array(capability, "cli_families")?,
            &format!("{id} CLI family"),
        )?;
        verify_string_array(
            checked_array(capability, "web_workflows")?,
            &format!("{id} Web workflow"),
        )?;
    }
    Ok(())
}

fn checked_array<'a>(
    value: &'a serde_json::Value,
    field: &str,
) -> BuildResult<&'a Vec<serde_json::Value>> {
    value
        .get(field)
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| failure(format!("checked Hub capability has no {field} array")))
}

fn verify_string_array(values: &[serde_json::Value], context: &str) -> BuildResult<()> {
    let mut seen = BTreeSet::new();
    for value in values {
        let value = value
            .as_str()
            .ok_or_else(|| failure(format!("{context} entry is not a string")))?;
        if value.trim().is_empty() || !seen.insert(value) {
            return Err(failure(format!("{context} entry is empty or duplicated")));
        }
    }
    Ok(())
}

fn checked_string<'a>(value: &'a serde_json::Value, field: &str) -> BuildResult<&'a str> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| failure(format!("checked Hub API method has no {field}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DescriptorTypes {
    service: String,
    method: String,
    input_message: String,
    output_message: String,
}

fn descriptor_map_by_constant(methods: &[ConnectMethod]) -> BTreeMap<String, DescriptorTypes> {
    let mut map = BTreeMap::new();
    for method in methods {
        let constant =
            rust_constant_identifier(&format!("{}_{}_PATH", method.service, method.method));
        let input_message = method
            .input_type
            .rsplit('.')
            .next()
            .unwrap_or(&method.input_type)
            .to_owned();
        let output_message = method
            .output_type
            .rsplit('.')
            .next()
            .unwrap_or(&method.output_type)
            .to_owned();
        map.insert(
            constant,
            DescriptorTypes {
                service: method.service.clone(),
                method: method.method.clone(),
                input_message,
                output_message,
            },
        );
    }
    map
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RustToken<'a> {
    Ident(&'a str),
    Dot,
    ColonColon,
    Lt,
    Gt,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Amp,
    Semi,
    Other,
}

fn tokenize_rust(source: &str) -> Vec<RustToken<'_>> {
    let bytes = source.as_bytes();
    let mut offset = 0;
    let mut tokens = Vec::new();

    while offset < bytes.len() {
        let byte = bytes[offset];
        if byte.is_ascii_whitespace() {
            offset += 1;
            continue;
        }
        if bytes[offset..].starts_with(b"//") {
            offset += bytes[offset..]
                .iter()
                .position(|candidate| *candidate == b'\n')
                .unwrap_or(bytes.len() - offset);
            continue;
        }
        if bytes[offset..].starts_with(b"/*") {
            let mut depth = 1_u32;
            offset += 2;
            while offset < bytes.len() && depth > 0 {
                if bytes[offset..].starts_with(b"/*") {
                    depth += 1;
                    offset += 2;
                } else if bytes[offset..].starts_with(b"*/") {
                    depth -= 1;
                    offset += 2;
                } else {
                    offset += 1;
                }
            }
            continue;
        }
        // Skip raw strings `r#"..."#` and byte raw strings `br#"..."#`.
        if let Some(next_offset) = try_skip_raw_string(bytes, offset) {
            offset = next_offset;
            continue;
        }
        if byte == b'"' {
            offset = skip_quoted_bytes(bytes, offset, b'"');
            continue;
        }
        if byte == b'b' && bytes.get(offset + 1) == Some(&b'"') {
            offset = skip_quoted_bytes(bytes, offset + 1, b'"');
            continue;
        }
        // Skip char literals `'x'`, `'\n'`, `'\u{...}'`, and byte literals `b'x'`
        // without consuming Rust lifetimes like `'static` or `'a`.
        if byte == b'\'' {
            if let Some(next_offset) = try_skip_char_literal(bytes, offset) {
                offset = next_offset;
                continue;
            }
            offset += 1;
            continue;
        }
        if byte == b'b' && bytes.get(offset + 1) == Some(&b'\'') {
            if let Some(next_offset) = try_skip_char_literal(bytes, offset + 1) {
                offset = next_offset;
                continue;
            }
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = offset;
            offset += 1;
            while offset < bytes.len()
                && (bytes[offset].is_ascii_alphanumeric() || bytes[offset] == b'_')
            {
                offset += 1;
            }
            if let Ok(ident) = std::str::from_utf8(&bytes[start..offset]) {
                tokens.push(RustToken::Ident(ident));
            }
            continue;
        }
        if bytes[offset..].starts_with(b"::") {
            tokens.push(RustToken::ColonColon);
            offset += 2;
            continue;
        }
        let token = match byte {
            b'.' => RustToken::Dot,
            b'<' => RustToken::Lt,
            b'>' => RustToken::Gt,
            b'(' => RustToken::LParen,
            b')' => RustToken::RParen,
            b'{' => RustToken::LBrace,
            b'}' => RustToken::RBrace,
            b'[' => RustToken::LBracket,
            b']' => RustToken::RBracket,
            b',' => RustToken::Comma,
            b'&' => RustToken::Amp,
            b';' => RustToken::Semi,
            _ => RustToken::Other,
        };
        tokens.push(token);
        offset += 1;
    }

    tokens
}

fn skip_quoted_bytes(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut offset = start + 1;
    while offset < bytes.len() {
        match bytes[offset] {
            b'\\' => offset = (offset + 2).min(bytes.len()),
            byte if byte == quote => return offset + 1,
            _ => offset += 1,
        }
    }
    bytes.len()
}

fn try_skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    if bytes.get(offset) == Some(&b'b') {
        offset += 1;
    }
    if bytes.get(offset) != Some(&b'r') {
        return None;
    }
    offset += 1;
    let hashes = bytes[offset..]
        .iter()
        .take_while(|byte| **byte == b'#')
        .count();
    offset += hashes;
    if bytes.get(offset) != Some(&b'"') {
        return None;
    }
    offset += 1;
    while offset < bytes.len() {
        if bytes[offset] == b'"'
            && bytes
                .get(offset + 1..offset + 1 + hashes)
                .is_some_and(|suffix| suffix.iter().all(|byte| *byte == b'#'))
        {
            return Some(offset + 1 + hashes);
        }
        offset += 1;
    }
    Some(bytes.len())
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        let mut offset = start + 2;
        while offset < bytes.len() && offset < start + 16 {
            if bytes[offset] == b'\'' {
                return Some(offset + 1);
            }
            if bytes[offset] == b'\n' {
                return None;
            }
            offset += 1;
        }
        None
    } else if bytes.get(start + 2) == Some(&b'\'') {
        Some(start + 3)
    } else {
        None
    }
}

fn verify_rpc_call_sites_in_source(
    file: &str,
    source: &str,
    descriptors: &BTreeMap<String, DescriptorTypes>,
    mismatches: &mut Vec<String>,
) -> usize {
    let tokens = tokenize_rust(source);
    let mut verified = 0usize;
    let mut index = 0usize;

    while index + 1 < tokens.len() {
        if tokens[index] != RustToken::Dot {
            index += 1;
            continue;
        }
        let RustToken::Ident(method_name) = tokens[index + 1] else {
            index += 1;
            continue;
        };
        if !matches!(
            method_name,
            "call"
                | "collect_pages"
                | "call_direct"
                | "call_direct_for_actor"
                | "call_direct_bound"
                | "call_publication"
                | "plan_topology"
                | "begin"
                | "apply_topology"
                | "apply_with"
                | "apply_with_outcome"
        ) {
            index += 1;
            continue;
        }

        let mut cursor = index + 2;
        let mut type_args = Vec::new();
        if tokens.get(cursor) == Some(&RustToken::ColonColon)
            && tokens.get(cursor + 1) == Some(&RustToken::Lt)
        {
            let Some((parsed_types, after_types)) = parse_angle_args(&tokens, cursor + 2) else {
                index += 1;
                continue;
            };
            type_args = parsed_types;
            cursor = after_types;
        }

        if tokens.get(cursor) != Some(&RustToken::LParen) {
            index += 1;
            continue;
        }
        let Some((call_args, _after_call)) = parse_paren_args(&tokens, cursor + 1) else {
            index += 1;
            continue;
        };

        let (path_arg_idx, req_arg_idx, explicit_req, explicit_resp) = match method_name {
            "call"
            | "collect_pages"
            | "call_direct"
            | "call_direct_for_actor"
            | "call_direct_bound"
            | "call_publication" => (
                0usize,
                Some(1usize),
                type_args
                    .first()
                    .and_then(|tokens| extract_type_name(tokens)),
                type_args
                    .get(1)
                    .and_then(|tokens| extract_type_name(tokens)),
            ),
            "plan_topology" | "begin" => (
                1usize,
                Some(2usize),
                type_args
                    .first()
                    .and_then(|tokens| extract_type_name(tokens)),
                Some("TopologyPlanResponse".to_string()),
            ),
            "apply_topology" => (
                1usize,
                None,
                Some("ApplyTopologyPlanRequest".to_string()),
                type_args
                    .first()
                    .and_then(|tokens| extract_type_name(tokens)),
            ),
            "apply_with" | "apply_with_outcome" => (
                1usize,
                Some(2usize),
                type_args
                    .first()
                    .and_then(|tokens| extract_type_name(tokens)),
                type_args
                    .get(1)
                    .and_then(|tokens| extract_type_name(tokens)),
            ),
            _ => {
                index += 1;
                continue;
            }
        };

        let Some(path_tokens) = call_args.get(path_arg_idx) else {
            index += 1;
            continue;
        };
        let path_constants = path_tokens
            .iter()
            .filter_map(|token| match token {
                RustToken::Ident(ident) if ident.ends_with("_PATH") => Some(*ident),
                _ => None,
            })
            .collect::<Vec<_>>();
        if path_constants.is_empty() {
            index += 1;
            continue;
        }

        let inferred_req = explicit_req.or_else(|| {
            req_arg_idx
                .and_then(|idx| call_args.get(idx))
                .and_then(|tokens| infer_request_type_from_expr(tokens))
        });

        for path_constant in path_constants {
            let Some(descriptor) = descriptors.get(path_constant) else {
                continue;
            };
            verified += 1;

            if let Some(req_type) = inferred_req.as_deref()
                && !is_generic_placeholder(req_type)
            {
                if req_type == "serde_json::Value" || req_type == "Value" {
                    mismatches.push(format!(
                        "{file}: `.{method_name}({path_constant})` uses untyped `{req_type}` for request; expected `{}`",
                        descriptor.input_message
                    ));
                } else if req_type != descriptor.input_message {
                    mismatches.push(format!(
                        "{file}: `.{method_name}({path_constant})` request type `{req_type}` does not match `{}/{}` input `{}`",
                        descriptor.service, descriptor.method, descriptor.input_message
                    ));
                }
            }

            if let Some(resp_type) = explicit_resp.as_deref()
                && !is_generic_placeholder(resp_type)
            {
                if resp_type == "serde_json::Value" || resp_type == "Value" {
                    mismatches.push(format!(
                        "{file}: `.{method_name}({path_constant})` uses untyped `{resp_type}` for response; expected `{}`",
                        descriptor.output_message
                    ));
                } else if resp_type != descriptor.output_message {
                    mismatches.push(format!(
                        "{file}: `.{method_name}({path_constant})` response type `{resp_type}` does not match `{}/{}` output `{}`",
                        descriptor.service, descriptor.method, descriptor.output_message
                    ));
                }
            }
        }

        index += 1;
    }

    verified
}

fn parse_angle_args<'a>(
    tokens: &[RustToken<'a>],
    start: usize,
) -> Option<(Vec<Vec<RustToken<'a>>>, usize)> {
    let mut args = Vec::new();
    let mut current = Vec::new();
    let mut angle_depth = 1usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut cursor = start;

    while cursor < tokens.len() {
        match tokens[cursor] {
            RustToken::Lt => {
                angle_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::Gt => {
                angle_depth -= 1;
                if angle_depth == 0 {
                    if !current.is_empty() {
                        args.push(current);
                    }
                    return Some((args, cursor + 1));
                }
                current.push(tokens[cursor]);
            }
            RustToken::LParen => {
                paren_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::RParen => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(tokens[cursor]);
            }
            RustToken::LBracket => {
                bracket_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::RBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(tokens[cursor]);
            }
            RustToken::Comma if angle_depth == 1 && paren_depth == 0 && bracket_depth == 0 => {
                args.push(std::mem::take(&mut current));
            }
            RustToken::Semi => return None,
            token => current.push(token),
        }
        cursor += 1;
    }
    None
}

fn parse_paren_args<'a>(
    tokens: &[RustToken<'a>],
    start: usize,
) -> Option<(Vec<Vec<RustToken<'a>>>, usize)> {
    let mut args = Vec::new();
    let mut current = Vec::new();
    let mut paren_depth = 1usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut cursor = start;

    while cursor < tokens.len() {
        match tokens[cursor] {
            RustToken::LParen => {
                paren_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::RParen => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    if !current.is_empty() {
                        args.push(current);
                    }
                    return Some((args, cursor + 1));
                }
                current.push(tokens[cursor]);
            }
            RustToken::LBrace => {
                brace_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(tokens[cursor]);
            }
            RustToken::LBracket => {
                bracket_depth += 1;
                current.push(tokens[cursor]);
            }
            RustToken::RBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(tokens[cursor]);
            }
            RustToken::Comma if paren_depth == 1 && brace_depth == 0 && bracket_depth == 0 => {
                args.push(std::mem::take(&mut current));
            }
            token => current.push(token),
        }
        cursor += 1;
    }
    None
}

fn extract_type_name(tokens: &[RustToken<'_>]) -> Option<String> {
    let idents = tokens
        .iter()
        .filter_map(|token| match token {
            RustToken::Ident(ident) => Some(*ident),
            _ => None,
        })
        .collect::<Vec<_>>();
    if idents.is_empty() || idents == ["_"] {
        return None;
    }
    if idents.ends_with(&["serde_json", "Value"]) {
        return Some("serde_json::Value".to_string());
    }
    idents.last().map(|ident| (*ident).to_string())
}

fn infer_request_type_from_expr(tokens: &[RustToken<'_>]) -> Option<String> {
    // Recognizes `PendingPlan::<helper_apply>` or `&reviewed.<helper_apply>()`.
    for window in tokens.windows(2) {
        if let [
            RustToken::ColonColon | RustToken::Dot,
            RustToken::Ident(method),
        ] = window
            && let Some(mapped) = pending_plan_apply_request_type(method)
        {
            return Some(mapped.to_string());
        }
    }

    // Recognizes direct struct literal construction like
    // `&aos_hub_api::GetInstanceSettingsRequest { ... }` or
    // `|page_token| aos_hub_api::ListDomainsRequest { ... }`.
    for (idx, token) in tokens.iter().enumerate() {
        if *token == RustToken::LBrace
            && let Some(RustToken::Ident(struct_name)) =
                idx.checked_sub(1).and_then(|i| tokens.get(i))
            && struct_name
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase())
        {
            return Some((*struct_name).to_string());
        }
    }

    None
}

fn pending_plan_apply_request_type(method: &str) -> Option<&'static str> {
    match method {
        "topology_apply" => Some("ApplyTopologyPlanRequest"),
        "organization_apply" => Some("ApplyOrganizationMutationRequest"),
        "project_apply" => Some("ApplyProjectMutationRequest"),
        "registry_apply" => Some("ApplyRegistryMutationRequest"),
        "cache_apply" => Some("ApplyBinaryCacheMutationRequest"),
        "cache_plan_apply" => Some("ApplyCachePlanRequest"),
        "container_apply" => Some("ApplyContainerMutationRequest"),
        "delete_apply" => Some("ApplyDeleteTopologyResourceRequest"),
        "binding_apply" => Some("ApplyBindingMutationRequest"),
        "storage_credential_apply" => Some("ApplyBindingCredentialRequest"),
        "consumer_grant_apply" => Some("ApplyConsumerScopeGrantRequest"),
        "topology_defaults_apply" => Some("ApplySetTopologyDefaultsRequest"),
        "domain_apply" => Some("ApplyDomainMutationRequest"),
        "domain_configuration_apply" => Some("ApplyDomainConfigurationRequest"),
        "network_policy_apply" => Some("ApplyNetworkPolicyMutationRequest"),
        "network_policy_revision_apply" => Some("ApplyNetworkPolicyRevisionRequest"),
        "network_policy_lifecycle_apply" => Some("ApplyNetworkPolicyLifecycleRequest"),
        "endpoint_apply" => Some("ApplyEndpointMutationRequest"),
        "endpoint_generation_apply" => Some("ApplyEndpointGenerationRequest"),
        "gateway_apply" => Some("ApplyGatewayMutationRequest"),
        "route_apply" => Some("ApplyRouteMutationRequest"),
        "route_advertisement_apply" => Some("ApplyRouteAdvertisementRequest"),
        "delivery_workflow_apply" => Some("ApplyDeliveryDestinationRequest"),
        "webhook_apply" => Some("ApplyWebhookMutationRequest"),
        _ => None,
    }
}

fn is_generic_placeholder(name: &str) -> bool {
    matches!(
        name,
        "RequestMessage" | "ResponseMessage" | "ApplyRequest" | "Q" | "R" | "T"
    )
}
