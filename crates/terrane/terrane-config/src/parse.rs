//! Strict JSON and TOML parsers for Terrane daemon configuration
//! (`Reference.Cli.configFromJson`, `Terrane.Config`).
//!
//! Both parsers reject unknown keys at every object level so typos in daemon
//! configuration fail closed at startup instead of being silently ignored.

use serde::Deserialize;
use serde_json::Value;
use terrane_core::ident::hex_decode;
use terrane_format::domain::Domain;
use thiserror::Error;

use crate::schema::{
    CacheConfig, Config, DEFAULT_MAX_PACK, DEFAULT_STAGING_AGE, DomainCache, Exposure,
    GatewayListen, ReaderMode, StoreKind, SurfaceKind, Tier, Timing, WriterMode,
};

const CONFIG_ALLOWED_KEYS: &[&str] = &[
    "tiers",
    "issuers",
    "cache",
    "caches",
    "exposures",
    "stagingAge",
    "timing",
    "gateway",
    "ipcDir",
];
const TIER_ALLOWED_KEYS: &[&str] = &["kind", "location", "home"];
const CACHE_ALLOWED_KEYS: &[&str] = &["directory", "limit", "grace"];
const DOMAIN_CACHE_ALLOWED_KEYS: &[&str] = &["domain", "directory", "projectId", "limit", "grace"];
const EXPOSURE_ALLOWED_KEYS: &[&str] = &[
    "view",
    "domain",
    "surface",
    "endpoint",
    "reader",
    "writer",
    "tokenFile",
    "retention",
];
const TIMING_ALLOWED_KEYS: &[&str] = &["window", "grace", "delay", "skew", "listLag"];
const GATEWAY_ALLOWED_KEYS: &[&str] = &["address", "tlsCert", "tlsKey", "maxPack"];

/// Error returned while parsing a Terrane configuration from JSON or TOML.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigParseError {
    /// An object contained a key not declared in the configuration schema.
    #[error("unknown configuration key `{0}`")]
    UnknownKey(String),

    /// A required field was missing or had the wrong type/value.
    #[error("invalid configuration field `{field}`: {message}")]
    InvalidField {
        /// Dotted field path.
        field: String,
        /// Diagnostic message.
        message: String,
    },

    /// TOML syntax or schema deserialization failure.
    #[error("TOML parse error: {0}")]
    Toml(String),
}

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigParseError {
    ConfigParseError::InvalidField {
        field: field.into(),
        message: message.into(),
    }
}

fn first_unknown_key(allowed: &[&str], value: &Value) -> Result<Option<String>, ConfigParseError> {
    let map = value
        .as_object()
        .ok_or_else(|| invalid("<root>", "expected JSON object"))?;
    Ok(map
        .keys()
        .find(|key| !allowed.contains(&key.as_str()))
        .cloned())
}

/// Scans a JSON configuration object and all of its known nested tables for
/// unknown keys (`Reference.Cli.unknownConfigKey`).
///
/// # Errors
///
/// Returns [`ConfigParseError::InvalidField`] if the root or a present nested
/// table is not a JSON object.
pub fn unknown_config_key(value: &Value) -> Result<Option<String>, ConfigParseError> {
    if let Some(key) = first_unknown_key(CONFIG_ALLOWED_KEYS, value)? {
        return Ok(Some(key));
    }
    if let Some(tiers) = value.get("tiers").and_then(Value::as_array) {
        for tier in tiers {
            if let Some(key) = first_unknown_key(TIER_ALLOWED_KEYS, tier)? {
                return Ok(Some(key));
            }
        }
    }
    if let Some(cache) = value.get("cache")
        && !cache.is_null()
        && let Some(key) = first_unknown_key(CACHE_ALLOWED_KEYS, cache)?
    {
        return Ok(Some(key));
    }
    if let Some(caches) = value.get("caches").and_then(Value::as_array) {
        for item in caches {
            if let Some(key) = first_unknown_key(DOMAIN_CACHE_ALLOWED_KEYS, item)? {
                return Ok(Some(key));
            }
        }
    }
    if let Some(exposures) = value.get("exposures").and_then(Value::as_array) {
        for exposure in exposures {
            if let Some(key) = first_unknown_key(EXPOSURE_ALLOWED_KEYS, exposure)? {
                return Ok(Some(key));
            }
        }
    }
    if let Some(timing) = value.get("timing")
        && !timing.is_null()
        && let Some(key) = first_unknown_key(TIMING_ALLOWED_KEYS, timing)?
    {
        return Ok(Some(key));
    }
    if let Some(gateway) = value.get("gateway")
        && !gateway.is_null()
        && let Some(key) = first_unknown_key(GATEWAY_ALLOWED_KEYS, gateway)?
    {
        return Ok(Some(key));
    }
    Ok(None)
}

fn config_domain_from_str(name: &str) -> Domain {
    if name == "public" {
        Domain::Public
    } else {
        Domain::Private(name.as_bytes().to_vec())
    }
}

fn req_str<'a>(obj: &'a Value, field: &str) -> Result<&'a str, ConfigParseError> {
    obj.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(field, "expected string"))
}

fn req_u64(obj: &Value, field: &str) -> Result<u64, ConfigParseError> {
    obj.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(field, "expected unsigned integer"))
}

fn req_bool(obj: &Value, field: &str) -> Result<bool, ConfigParseError> {
    obj.get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(field, "expected boolean"))
}

fn parse_tier_json(value: &Value) -> Result<Tier, ConfigParseError> {
    if let Some(key) = first_unknown_key(TIER_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let kind = match req_str(value, "kind")? {
        "directory" => StoreKind::Directory,
        "shared" => StoreKind::Shared,
        "bucket" => StoreKind::Bucket,
        "gateway" => StoreKind::Gateway,
        other => {
            return Err(invalid(
                "tiers[].kind",
                format!("unknown store kind {other}"),
            ));
        }
    };
    Ok(Tier {
        kind,
        location: req_str(value, "location")?.to_owned(),
        home: req_bool(value, "home")?,
    })
}

fn parse_domain_cache_json(value: &Value) -> Result<DomainCache, ConfigParseError> {
    if let Some(key) = first_unknown_key(DOMAIN_CACHE_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    Ok(DomainCache {
        domain: config_domain_from_str(req_str(value, "domain")?),
        directory: req_str(value, "directory")?.to_owned(),
        project_id: req_u64(value, "projectId")?,
        limit: req_u64(value, "limit")?,
        grace: req_u64(value, "grace")?,
    })
}

fn parse_gateway_json(value: &Value) -> Result<GatewayListen, ConfigParseError> {
    if let Some(key) = first_unknown_key(GATEWAY_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let opt_str = |field: &str| -> Result<Option<String>, ConfigParseError> {
        match value.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(invalid(field, "expected string or null")),
        }
    };
    let max_pack = match value.get("maxPack") {
        None => DEFAULT_MAX_PACK,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| invalid("gateway.maxPack", "expected unsigned integer"))?,
    };
    Ok(GatewayListen {
        address: req_str(value, "address")?.to_owned(),
        tls_cert: opt_str("tlsCert")?,
        tls_key: opt_str("tlsKey")?,
        max_pack,
    })
}

fn parse_exposure_json(value: &Value) -> Result<Exposure, ConfigParseError> {
    if let Some(key) = first_unknown_key(EXPOSURE_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let surface = match req_str(value, "surface")? {
        "mount" => SurfaceKind::Mount,
        "image" => SurfaceKind::Image,
        "nix" => SurfaceKind::Nix,
        "reapi" => SurfaceKind::Reapi,
        "oci" => SurfaceKind::Oci,
        "actions" => SurfaceKind::Actions,
        other => {
            return Err(invalid(
                "exposures[].surface",
                format!("unknown surface {other}"),
            ));
        }
    };
    let reader = match req_str(value, "reader")? {
        "pinned" => ReaderMode::Pinned,
        "following" => ReaderMode::Following,
        other => {
            return Err(invalid(
                "exposures[].reader",
                format!("unknown reader mode {other}"),
            ));
        }
    };
    let writer = match value.get("writer") {
        Some(Value::Null) => None,
        Some(Value::String(s)) if s == "manual" => Some(WriterMode::Manual),
        Some(Value::String(s)) if s == "onFsync" => Some(WriterMode::OnFsync),
        other => {
            return Err(invalid(
                "exposures[].writer",
                format!("unknown writer mode {other:?}"),
            ));
        }
    };
    let domain = match value.get("domain") {
        None | Some(Value::Null) => Domain::Public,
        Some(Value::String(s)) => config_domain_from_str(s),
        Some(_) => return Err(invalid("exposures[].domain", "expected string or null")),
    };
    let retention = match value.get("retention") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid("exposures[].retention", "expected unsigned integer"))?,
        ),
    };
    Ok(Exposure {
        view: req_str(value, "view")?.to_owned(),
        surface,
        endpoint: req_str(value, "endpoint")?.to_owned(),
        reader,
        writer,
        token_file: req_str(value, "tokenFile")?.to_owned(),
        retention,
        domain,
    })
}

/// Parses a [`Config`] from a JSON value, rejecting any unknown key at any
/// object level (`Reference.Cli.configFromJson`).
///
/// # Errors
///
/// Returns [`ConfigParseError::UnknownKey`] on any undeclared object key or
/// [`ConfigParseError::InvalidField`] on missing or mistyped fields.
pub fn parse_config_json(value: &Value) -> Result<Config, ConfigParseError> {
    if let Some(key) = unknown_config_key(value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }

    let raw_tiers = value
        .get("tiers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("tiers", "expected array"))?;
    let tiers: Vec<Tier> = raw_tiers
        .iter()
        .map(parse_tier_json)
        .collect::<Result<_, _>>()?;

    let raw_issuers = value
        .get("issuers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("issuers", "expected array"))?;
    let mut issuers = Vec::with_capacity(raw_issuers.len());
    for entry in raw_issuers {
        let digits = entry
            .as_str()
            .ok_or_else(|| invalid("issuers[]", "expected lowercase hex string"))?;
        let bytes = hex_decode(digits)
            .map_err(|_| invalid("issuers[]", format!("not lowercase hexadecimal: {digits}")))?;
        issuers.push(bytes);
    }

    let cache = match value.get("cache") {
        Some(Value::Null) => None,
        Some(cache_val) => {
            if let Some(key) = first_unknown_key(CACHE_ALLOWED_KEYS, cache_val)? {
                return Err(ConfigParseError::UnknownKey(key));
            }
            Some(CacheConfig {
                directory: req_str(cache_val, "directory")?.to_owned(),
                limit: req_u64(cache_val, "limit")?,
                grace: req_u64(cache_val, "grace")?,
            })
        }
        None => return Err(invalid("cache", "missing field `cache`")),
    };

    let caches = match value.get("caches") {
        None | Some(Value::Null) => Vec::new(),
        Some(arr) => {
            let items = arr
                .as_array()
                .ok_or_else(|| invalid("caches", "expected array or null"))?;
            items
                .iter()
                .map(parse_domain_cache_json)
                .collect::<Result<_, _>>()?
        }
    };

    let raw_exposures = value
        .get("exposures")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("exposures", "expected array"))?;
    let exposures: Vec<Exposure> = raw_exposures
        .iter()
        .map(parse_exposure_json)
        .collect::<Result<_, _>>()?;

    let timing = match value.get("timing") {
        None => Timing::standard(),
        Some(timing_val) => {
            if let Some(key) = first_unknown_key(TIMING_ALLOWED_KEYS, timing_val)? {
                return Err(ConfigParseError::UnknownKey(key));
            }
            Timing {
                window: req_u64(timing_val, "window")?,
                grace: req_u64(timing_val, "grace")?,
                delay: req_u64(timing_val, "delay")?,
                skew: req_u64(timing_val, "skew")?,
                list_lag: req_u64(timing_val, "listLag")?,
            }
        }
    };

    let gateway = match value.get("gateway") {
        None | Some(Value::Null) => None,
        Some(gw_val) => Some(parse_gateway_json(gw_val)?),
    };

    let ipc_dir = match value.get("ipcDir") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(invalid("ipcDir", "expected string or null")),
    };

    let staging_age = match value.get("stagingAge") {
        None => DEFAULT_STAGING_AGE,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| invalid("stagingAge", "expected unsigned integer"))?,
    };

    Ok(Config {
        tiers,
        issuers,
        cache,
        exposures,
        staging_age,
        timing,
        caches,
        gateway,
        ipc_dir,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTierToml {
    kind: String,
    location: String,
    home: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCacheToml {
    directory: String,
    limit: u64,
    grace: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawDomainCacheToml {
    domain: String,
    directory: String,
    project_id: u64,
    limit: u64,
    grace: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawGatewayToml {
    address: String,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    #[serde(default = "default_max_pack")]
    max_pack: u64,
}

const fn default_max_pack() -> u64 {
    DEFAULT_MAX_PACK
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawExposureToml {
    view: String,
    domain: Option<String>,
    surface: String,
    endpoint: String,
    reader: String,
    writer: Option<String>,
    token_file: String,
    retention: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawTimingToml {
    window: u64,
    grace: u64,
    delay: u64,
    skew: u64,
    list_lag: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawConfigToml {
    #[serde(default)]
    tiers: Vec<RawTierToml>,
    #[serde(default)]
    issuers: Vec<String>,
    cache: Option<RawCacheToml>,
    #[serde(default)]
    caches: Vec<RawDomainCacheToml>,
    #[serde(default)]
    exposures: Vec<RawExposureToml>,
    #[serde(default = "default_staging_age")]
    staging_age: u64,
    timing: Option<RawTimingToml>,
    gateway: Option<RawGatewayToml>,
    ipc_dir: Option<String>,
}

const fn default_staging_age() -> u64 {
    DEFAULT_STAGING_AGE
}

/// Parses a [`Config`] from TOML text with strict unknown-key rejection
/// (`#[serde(deny_unknown_fields)]`).
///
/// # Errors
///
/// Returns [`ConfigParseError::Toml`] on syntax or unknown-key errors, or
/// [`ConfigParseError::InvalidField`] on invalid enum/hex values.
pub fn parse_config_toml(input: &str) -> Result<Config, ConfigParseError> {
    let raw: RawConfigToml =
        toml::from_str(input).map_err(|err| ConfigParseError::Toml(err.to_string()))?;

    let mut tiers = Vec::with_capacity(raw.tiers.len());
    for tier in raw.tiers {
        let kind = match tier.kind.as_str() {
            "directory" => StoreKind::Directory,
            "shared" => StoreKind::Shared,
            "bucket" => StoreKind::Bucket,
            "gateway" => StoreKind::Gateway,
            other => {
                return Err(invalid(
                    "tiers[].kind",
                    format!("unknown store kind {other}"),
                ));
            }
        };
        tiers.push(Tier {
            kind,
            location: tier.location,
            home: tier.home,
        });
    }

    let mut issuers = Vec::with_capacity(raw.issuers.len());
    for digits in raw.issuers {
        let bytes = hex_decode(&digits)
            .map_err(|_| invalid("issuers[]", format!("not lowercase hexadecimal: {digits}")))?;
        issuers.push(bytes);
    }

    let cache = raw.cache.map(|c| CacheConfig {
        directory: c.directory,
        limit: c.limit,
        grace: c.grace,
    });

    let caches = raw
        .caches
        .into_iter()
        .map(|c| DomainCache {
            domain: config_domain_from_str(&c.domain),
            directory: c.directory,
            project_id: c.project_id,
            limit: c.limit,
            grace: c.grace,
        })
        .collect();

    let mut exposures = Vec::with_capacity(raw.exposures.len());
    for exp in raw.exposures {
        let surface = match exp.surface.as_str() {
            "mount" => SurfaceKind::Mount,
            "image" => SurfaceKind::Image,
            "nix" => SurfaceKind::Nix,
            "reapi" => SurfaceKind::Reapi,
            "oci" => SurfaceKind::Oci,
            "actions" => SurfaceKind::Actions,
            other => {
                return Err(invalid(
                    "exposures[].surface",
                    format!("unknown surface {other}"),
                ));
            }
        };
        let reader = match exp.reader.as_str() {
            "pinned" => ReaderMode::Pinned,
            "following" => ReaderMode::Following,
            other => {
                return Err(invalid(
                    "exposures[].reader",
                    format!("unknown reader mode {other}"),
                ));
            }
        };
        let writer = match exp.writer.as_deref() {
            None => None,
            Some("manual") => Some(WriterMode::Manual),
            Some("onFsync") => Some(WriterMode::OnFsync),
            Some(other) => {
                return Err(invalid(
                    "exposures[].writer",
                    format!("unknown writer mode {other}"),
                ));
            }
        };
        let domain = exp
            .domain
            .as_deref()
            .map_or(Domain::Public, config_domain_from_str);
        exposures.push(Exposure {
            view: exp.view,
            surface,
            endpoint: exp.endpoint,
            reader,
            writer,
            token_file: exp.token_file,
            retention: exp.retention,
            domain,
        });
    }

    let timing = raw.timing.map_or_else(Timing::standard, |t| Timing {
        window: t.window,
        grace: t.grace,
        delay: t.delay,
        skew: t.skew,
        list_lag: t.list_lag,
    });

    let gateway = raw.gateway.map(|g| GatewayListen {
        address: g.address,
        tls_cert: g.tls_cert,
        tls_key: g.tls_key,
        max_pack: g.max_pack,
    });

    Ok(Config {
        tiers,
        issuers,
        cache,
        exposures,
        staging_age: raw.staging_age,
        timing,
        caches,
        gateway,
        ipc_dir: raw.ipc_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::problems;

    #[test]
    fn toml_parses_valid_config_and_rejects_unknown_keys() {
        let toml_text = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]
ipcDir = "/run/terrane"

[[tiers]]
kind = "bucket"
location = "s3://terrane-home/store"
home = true

[gateway]
address = "127.0.0.1:8443"
tlsCert = "/etc/terrane/tls.crt"
tlsKey = "/etc/terrane/tls.key"
maxPack = 134217728
"#;
        let parsed = parse_config_toml(toml_text);
        assert!(parsed.is_ok());
        if let Ok(cfg) = parsed {
            assert!(problems(&cfg).is_empty());
        }

        let bad_toml = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]
unknownKey = true
"#;
        assert!(matches!(
            parse_config_toml(bad_toml),
            Err(ConfigParseError::Toml(_))
        ));
    }
}
