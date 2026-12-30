//! Strict JSON and TOML parsers for Terrane daemon configuration
//! (`Reference.Cli.configFromJson`, `Terrane.Config`).
//!
//! Both parsers reject unknown keys at every object level so typos in daemon
//! configuration fail closed at startup instead of being silently ignored.

use serde::Deserialize;
use serde_json::Value;
use terrane_catalog::CatalogTiming;
use terrane_core::ident::hex_decode;
use terrane_format::domain::Domain;
use thiserror::Error;

use crate::schema::{
    CacheConfig, CatalogConfig, CompactorConfig, Config, DEFAULT_COMPACTOR_BLOOM_BITS,
    DEFAULT_COMPACTOR_POLL_SECONDS, DEFAULT_COMPACTOR_TIMESTAMP_TTL, DEFAULT_GC_LEASE_MARGIN,
    DEFAULT_GC_LEASE_TERM, DEFAULT_GC_SWEEP_SECONDS, DEFAULT_MAX_INODES, DEFAULT_MAX_PACK,
    DEFAULT_MAX_SCAN_LIMIT, DEFAULT_STAGING_AGE, DomainCache, Exposure, GatewayListen, GcConfig,
    QuorumRuleConfig, ReaderMode, StoreKind, StoreRouteConfig, StoreRouteMode, SurfaceKind, Tier,
    WriterMode,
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
    "catalog",
    "compactor",
    "gc",
];
const TIER_ALLOWED_KEYS: &[&str] = &["kind", "location", "home"];
const CACHE_ALLOWED_KEYS: &[&str] = &["directory", "limit", "grace", "tokenFile"];
const DOMAIN_CACHE_ALLOWED_KEYS: &[&str] = &[
    "domain",
    "directory",
    "projectId",
    "limit",
    "grace",
    "maxInodes",
    "tokenFile",
];
const EXPOSURE_ALLOWED_KEYS: &[&str] = &[
    "view",
    "domain",
    "surface",
    "endpoint",
    "reader",
    "writer",
    "tokenFile",
    "retention",
    "selector",
    "freshness",
    "quotaBytes",
    "allowDangling",
];
const TIMING_ALLOWED_KEYS: &[&str] = &["writerTtl", "readerTtl", "listLag", "grace", "variantTtl"];
const GATEWAY_ALLOWED_KEYS: &[&str] = &[
    "address",
    "tlsCert",
    "tlsKey",
    "maxPack",
    "defaultSelector",
    "maxScanLimit",
    "accessTouchTokenFile",
    "adminAddress",
    "readOnly",
    "maxReplayEntries",
    "stagingDir",
    "loopbackNixAddress",
    "writeGateway",
    "surfaceBearerTokens",
    "publicUrl",
    "maxSurfaceUploadBytes",
    "http1HeaderReadTimeoutSecs",
    "http2KeepAliveIntervalSecs",
    "http2KeepAliveTimeoutSecs",
    "storeRequestTimeoutSecs",
    "maxConcurrentConnections",
    "packCacheBytes",
    "shardCacheBytes",
    "replayMaxSkewSecs",
    "nixSigningKeyFile",
];
const CATALOG_ALLOWED_KEYS: &[&str] = &[
    "catalogId",
    "snapshotKeys",
    "tsKeys",
    "compactLeaseTerm",
    "compactLeaseMargin",
    "minFreshness",
    "quorumRules",
    "routes",
];
const QUORUM_RULE_ALLOWED_KEYS: &[&str] =
    &["labelKey", "labelValue", "authorizedEndorsers", "threshold"];
const ROUTE_ALLOWED_KEYS: &[&str] = &["prefix", "cred", "bucket", "mode"];
const COMPACTOR_ALLOWED_KEYS: &[&str] = &[
    "holder",
    "snapshotKeyFile",
    "tsKeyFile",
    "pollSeconds",
    "timestampTtl",
    "bloomBits",
    "trustedTouchWriters",
];
const GC_ALLOWED_KEYS: &[&str] = &["holder", "leaseTerm", "leaseMargin", "sweepSeconds"];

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
    if let Some(cat) = value.get("catalog")
        && !cat.is_null()
    {
        if let Some(key) = first_unknown_key(CATALOG_ALLOWED_KEYS, cat)? {
            return Ok(Some(key));
        }
        if let Some(rules) = cat.get("quorumRules").and_then(Value::as_array) {
            for rule in rules {
                if let Some(key) = first_unknown_key(QUORUM_RULE_ALLOWED_KEYS, rule)? {
                    return Ok(Some(key));
                }
            }
        }
        if let Some(routes) = cat.get("routes").and_then(Value::as_array) {
            for route in routes {
                if let Some(key) = first_unknown_key(ROUTE_ALLOWED_KEYS, route)? {
                    return Ok(Some(key));
                }
            }
        }
    }
    if let Some(comp) = value.get("compactor")
        && !comp.is_null()
        && let Some(key) = first_unknown_key(COMPACTOR_ALLOWED_KEYS, comp)?
    {
        return Ok(Some(key));
    }
    if let Some(gc) = value.get("gc")
        && !gc.is_null()
        && let Some(key) = first_unknown_key(GC_ALLOWED_KEYS, gc)?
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

fn opt_str(obj: &Value, field: &str) -> Result<Option<String>, ConfigParseError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid(field, "expected string or null")),
    }
}

fn opt_u64(obj: &Value, field: &str, full_field: &str) -> Result<Option<u64>, ConfigParseError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(full_field, "expected unsigned integer")),
    }
}

fn opt_u64_default(obj: &Value, field: &str, default: u64) -> Result<u64, ConfigParseError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| invalid(field, "expected unsigned integer")),
    }
}

fn decode_hex_field(field: &str, digits: &str) -> Result<Vec<u8>, ConfigParseError> {
    hex_decode(digits).map_err(|_| invalid(field, format!("not lowercase hexadecimal: {digits}")))
}

fn parse_route_mode(field: &str, mode: &str) -> Result<StoreRouteMode, ConfigParseError> {
    match mode {
        "readWrite" => Ok(StoreRouteMode::ReadWrite),
        "createSwap" => Ok(StoreRouteMode::CreateSwap),
        "createOnly" => Ok(StoreRouteMode::CreateOnly),
        "readOnly" => Ok(StoreRouteMode::ReadOnly),
        other => Err(invalid(field, format!("unknown route mode {other}"))),
    }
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
        max_inodes: opt_u64_default(value, "maxInodes", DEFAULT_MAX_INODES)?,
        token_file: opt_str(value, "tokenFile")?,
    })
}

fn parse_gateway_json(value: &Value) -> Result<GatewayListen, ConfigParseError> {
    if let Some(key) = first_unknown_key(GATEWAY_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let max_pack = match value.get("maxPack") {
        None => DEFAULT_MAX_PACK,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| invalid("gateway.maxPack", "expected unsigned integer"))?,
    };
    let read_only = match value.get("readOnly") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| invalid("gateway.readOnly", "expected boolean"))?,
    };
    let max_replay_entries = opt_u64(value, "maxReplayEntries", "gateway.maxReplayEntries")?;
    let max_surface_upload_bytes = opt_u64(
        value,
        "maxSurfaceUploadBytes",
        "gateway.maxSurfaceUploadBytes",
    )?;
    let http1_header_read_timeout_secs = opt_u64(
        value,
        "http1HeaderReadTimeoutSecs",
        "gateway.http1HeaderReadTimeoutSecs",
    )?;
    let http2_keep_alive_interval_secs = opt_u64(
        value,
        "http2KeepAliveIntervalSecs",
        "gateway.http2KeepAliveIntervalSecs",
    )?;
    let http2_keep_alive_timeout_secs = opt_u64(
        value,
        "http2KeepAliveTimeoutSecs",
        "gateway.http2KeepAliveTimeoutSecs",
    )?;
    let store_request_timeout_secs = opt_u64(
        value,
        "storeRequestTimeoutSecs",
        "gateway.storeRequestTimeoutSecs",
    )?;
    let max_concurrent_connections = opt_u64(
        value,
        "maxConcurrentConnections",
        "gateway.maxConcurrentConnections",
    )?;
    let pack_cache_bytes = opt_u64(value, "packCacheBytes", "gateway.packCacheBytes")?;
    let shard_cache_bytes = opt_u64(value, "shardCacheBytes", "gateway.shardCacheBytes")?;
    let replay_max_skew_secs = opt_u64(value, "replayMaxSkewSecs", "gateway.replayMaxSkewSecs")?;
    Ok(GatewayListen {
        address: req_str(value, "address")?.to_owned(),
        tls_cert: opt_str(value, "tlsCert")?,
        tls_key: opt_str(value, "tlsKey")?,
        max_pack,
        default_selector: opt_str(value, "defaultSelector")?,
        max_scan_limit: opt_u64_default(value, "maxScanLimit", DEFAULT_MAX_SCAN_LIMIT)?,
        access_touch_token_file: opt_str(value, "accessTouchTokenFile")?,
        admin_address: opt_str(value, "adminAddress")?,
        read_only,
        max_replay_entries,
        staging_dir: opt_str(value, "stagingDir")?,
        loopback_nix_address: opt_str(value, "loopbackNixAddress")?,
        write_gateway: opt_str(value, "writeGateway")?,
        surface_bearer_tokens: opt_str(value, "surfaceBearerTokens")?,
        public_url: opt_str(value, "publicUrl")?,
        max_surface_upload_bytes,
        http1_header_read_timeout_secs,
        http2_keep_alive_interval_secs,
        http2_keep_alive_timeout_secs,
        store_request_timeout_secs,
        max_concurrent_connections,
        pack_cache_bytes,
        shard_cache_bytes,
        replay_max_skew_secs,
        nix_signing_key_file: opt_str(value, "nixSigningKeyFile")?,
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
    let quota_bytes = match value.get("quotaBytes") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid("exposures[].quotaBytes", "expected unsigned integer"))?,
        ),
    };
    let allow_dangling = match value.get("allowDangling") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| invalid("exposures[].allowDangling", "expected boolean"))?,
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
        selector: opt_str(value, "selector")?,
        freshness: opt_str(value, "freshness")?,
        quota_bytes,
        allow_dangling,
    })
}

fn parse_quorum_rule_json(value: &Value) -> Result<QuorumRuleConfig, ConfigParseError> {
    if let Some(key) = first_unknown_key(QUORUM_RULE_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let raw_endorsers = value
        .get("authorizedEndorsers")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid(
                "catalog.quorumRules[].authorizedEndorsers",
                "expected array",
            )
        })?;
    let mut authorized_endorsers = Vec::with_capacity(raw_endorsers.len());
    for entry in raw_endorsers {
        let digits = entry.as_str().ok_or_else(|| {
            invalid(
                "catalog.quorumRules[].authorizedEndorsers[]",
                "expected hex string",
            )
        })?;
        authorized_endorsers.push(decode_hex_field(
            "catalog.quorumRules[].authorizedEndorsers[]",
            digits,
        )?);
    }
    let threshold = usize::try_from(req_u64(value, "threshold")?)
        .map_err(|_| invalid("catalog.quorumRules[].threshold", "out of range"))?;
    Ok(QuorumRuleConfig {
        label_key: req_str(value, "labelKey")?.as_bytes().to_vec(),
        label_value: req_str(value, "labelValue")?.as_bytes().to_vec(),
        authorized_endorsers,
        threshold,
    })
}

fn parse_route_json(value: &Value) -> Result<StoreRouteConfig, ConfigParseError> {
    if let Some(key) = first_unknown_key(ROUTE_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    Ok(StoreRouteConfig {
        prefix: req_str(value, "prefix")?.as_bytes().to_vec(),
        cred: req_str(value, "cred")?.to_owned(),
        bucket: req_str(value, "bucket")?.to_owned(),
        mode: parse_route_mode("catalog.routes[].mode", req_str(value, "mode")?)?,
    })
}

fn parse_catalog_json(value: &Value) -> Result<CatalogConfig, ConfigParseError> {
    if let Some(key) = first_unknown_key(CATALOG_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let catalog_id = decode_hex_field("catalog.catalogId", req_str(value, "catalogId")?)?;

    let raw_snaps = value
        .get("snapshotKeys")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("catalog.snapshotKeys", "expected array"))?;
    let mut snapshot_keys = Vec::with_capacity(raw_snaps.len());
    for entry in raw_snaps {
        let digits = entry
            .as_str()
            .ok_or_else(|| invalid("catalog.snapshotKeys[]", "expected hex string"))?;
        snapshot_keys.push(decode_hex_field("catalog.snapshotKeys[]", digits)?);
    }

    let raw_ts = value
        .get("tsKeys")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("catalog.tsKeys", "expected array"))?;
    let mut ts_keys = Vec::with_capacity(raw_ts.len());
    for entry in raw_ts {
        let digits = entry
            .as_str()
            .ok_or_else(|| invalid("catalog.tsKeys[]", "expected hex string"))?;
        ts_keys.push(decode_hex_field("catalog.tsKeys[]", digits)?);
    }

    let min_freshness = match value.get("minFreshness") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| invalid("catalog.minFreshness", "expected unsigned integer"))?,
        ),
    };

    let quorum_rules = match value.get("quorumRules") {
        None | Some(Value::Null) => Vec::new(),
        Some(arr) => arr
            .as_array()
            .ok_or_else(|| invalid("catalog.quorumRules", "expected array"))?
            .iter()
            .map(parse_quorum_rule_json)
            .collect::<Result<_, _>>()?,
    };

    let routes = match value.get("routes") {
        None | Some(Value::Null) => Vec::new(),
        Some(arr) => arr
            .as_array()
            .ok_or_else(|| invalid("catalog.routes", "expected array"))?
            .iter()
            .map(parse_route_json)
            .collect::<Result<_, _>>()?,
    };

    Ok(CatalogConfig {
        catalog_id,
        snapshot_keys,
        ts_keys,
        compact_lease_term: req_u64(value, "compactLeaseTerm")?,
        compact_lease_margin: req_u64(value, "compactLeaseMargin")?,
        min_freshness,
        quorum_rules,
        routes,
    })
}

fn parse_compactor_json(value: &Value) -> Result<CompactorConfig, ConfigParseError> {
    if let Some(key) = first_unknown_key(COMPACTOR_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    let trusted_touch_writers = match value.get("trustedTouchWriters") {
        None | Some(Value::Null) => Vec::new(),
        Some(arr) => {
            let items = arr
                .as_array()
                .ok_or_else(|| invalid("compactor.trustedTouchWriters", "expected array"))?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| invalid("compactor.trustedTouchWriters[]", "expected string"))?;
                out.push(s.as_bytes().to_vec());
            }
            out
        }
    };
    Ok(CompactorConfig {
        holder: req_str(value, "holder")?.to_owned(),
        snapshot_key_file: req_str(value, "snapshotKeyFile")?.to_owned(),
        ts_key_file: req_str(value, "tsKeyFile")?.to_owned(),
        poll_seconds: opt_u64_default(value, "pollSeconds", DEFAULT_COMPACTOR_POLL_SECONDS)?,
        timestamp_ttl: opt_u64_default(value, "timestampTtl", DEFAULT_COMPACTOR_TIMESTAMP_TTL)?,
        bloom_bits: opt_u64_default(value, "bloomBits", DEFAULT_COMPACTOR_BLOOM_BITS)?,
        trusted_touch_writers,
    })
}

fn parse_gc_json(value: &Value) -> Result<GcConfig, ConfigParseError> {
    if let Some(key) = first_unknown_key(GC_ALLOWED_KEYS, value)? {
        return Err(ConfigParseError::UnknownKey(key));
    }
    Ok(GcConfig {
        holder: req_str(value, "holder")?.to_owned(),
        lease_term: opt_u64_default(value, "leaseTerm", DEFAULT_GC_LEASE_TERM)?,
        lease_margin: opt_u64_default(value, "leaseMargin", DEFAULT_GC_LEASE_MARGIN)?,
        sweep_seconds: opt_u64_default(value, "sweepSeconds", DEFAULT_GC_SWEEP_SECONDS)?,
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
        issuers.push(decode_hex_field("issuers[]", digits)?);
    }

    let cache = match value.get("cache") {
        None | Some(Value::Null) => None,
        Some(cache_val) => {
            if let Some(key) = first_unknown_key(CACHE_ALLOWED_KEYS, cache_val)? {
                return Err(ConfigParseError::UnknownKey(key));
            }
            Some(CacheConfig {
                directory: req_str(cache_val, "directory")?.to_owned(),
                limit: req_u64(cache_val, "limit")?,
                grace: req_u64(cache_val, "grace")?,
                token_file: opt_str(cache_val, "tokenFile")?,
            })
        }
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
        None | Some(Value::Null) => CatalogTiming::standard(),
        Some(timing_val) => {
            if let Some(key) = first_unknown_key(TIMING_ALLOWED_KEYS, timing_val)? {
                return Err(ConfigParseError::UnknownKey(key));
            }
            CatalogTiming {
                writer_ttl: req_u64(timing_val, "writerTtl")?,
                reader_ttl: req_u64(timing_val, "readerTtl")?,
                list_lag: req_u64(timing_val, "listLag")?,
                grace: req_u64(timing_val, "grace")?,
                variant_ttl: opt_u64_default(
                    timing_val,
                    "variantTtl",
                    CatalogTiming::standard().variant_ttl,
                )?,
            }
        }
    };

    let gateway = match value.get("gateway") {
        None | Some(Value::Null) => None,
        Some(gw_val) => Some(parse_gateway_json(gw_val)?),
    };

    let ipc_dir = opt_str(value, "ipcDir")?;

    let catalog = match value.get("catalog") {
        None | Some(Value::Null) => None,
        Some(cat_val) => Some(parse_catalog_json(cat_val)?),
    };

    let compactor = match value.get("compactor") {
        None | Some(Value::Null) => None,
        Some(comp_val) => Some(parse_compactor_json(comp_val)?),
    };

    let gc = match value.get("gc") {
        None | Some(Value::Null) => None,
        Some(gc_val) => Some(parse_gc_json(gc_val)?),
    };

    let staging_age = opt_u64_default(value, "stagingAge", DEFAULT_STAGING_AGE)?;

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
        catalog,
        compactor,
        gc,
    })
}

// ---------------------------------------------------------------------------
// Strict TOML parser (`#[serde(deny_unknown_fields)]`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTierToml {
    kind: String,
    location: String,
    home: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawCacheToml {
    directory: String,
    limit: u64,
    grace: u64,
    token_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawDomainCacheToml {
    domain: String,
    directory: String,
    project_id: u64,
    limit: u64,
    grace: u64,
    #[serde(default = "default_max_inodes")]
    max_inodes: u64,
    token_file: Option<String>,
}

const fn default_max_inodes() -> u64 {
    DEFAULT_MAX_INODES
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawGatewayToml {
    address: String,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    #[serde(default = "default_max_pack")]
    max_pack: u64,
    default_selector: Option<String>,
    #[serde(default = "default_max_scan_limit")]
    max_scan_limit: u64,
    access_touch_token_file: Option<String>,
    admin_address: Option<String>,
    #[serde(default)]
    read_only: bool,
    max_replay_entries: Option<u64>,
    staging_dir: Option<String>,
    loopback_nix_address: Option<String>,
    write_gateway: Option<String>,
    surface_bearer_tokens: Option<String>,
    public_url: Option<String>,
    max_surface_upload_bytes: Option<u64>,
    http1_header_read_timeout_secs: Option<u64>,
    http2_keep_alive_interval_secs: Option<u64>,
    http2_keep_alive_timeout_secs: Option<u64>,
    store_request_timeout_secs: Option<u64>,
    max_concurrent_connections: Option<u64>,
    pack_cache_bytes: Option<u64>,
    shard_cache_bytes: Option<u64>,
    replay_max_skew_secs: Option<u64>,
    nix_signing_key_file: Option<String>,
}

const fn default_max_pack() -> u64 {
    DEFAULT_MAX_PACK
}

const fn default_max_scan_limit() -> u64 {
    DEFAULT_MAX_SCAN_LIMIT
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
    selector: Option<String>,
    freshness: Option<String>,
    quota_bytes: Option<u64>,
    #[serde(default)]
    allow_dangling: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawTimingToml {
    writer_ttl: u64,
    reader_ttl: u64,
    list_lag: u64,
    grace: u64,
    #[serde(default = "default_variant_ttl")]
    variant_ttl: u64,
}

const fn default_variant_ttl() -> u64 {
    CatalogTiming::standard().variant_ttl
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawQuorumRuleToml {
    label_key: String,
    label_value: String,
    authorized_endorsers: Vec<String>,
    threshold: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteToml {
    prefix: String,
    cred: String,
    bucket: String,
    mode: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawCatalogToml {
    catalog_id: String,
    snapshot_keys: Vec<String>,
    ts_keys: Vec<String>,
    compact_lease_term: u64,
    compact_lease_margin: u64,
    min_freshness: Option<u64>,
    #[serde(default)]
    quorum_rules: Vec<RawQuorumRuleToml>,
    #[serde(default)]
    routes: Vec<RawRouteToml>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawCompactorToml {
    holder: String,
    snapshot_key_file: String,
    ts_key_file: String,
    #[serde(default = "default_compactor_poll_seconds")]
    poll_seconds: u64,
    #[serde(default = "default_compactor_timestamp_ttl")]
    timestamp_ttl: u64,
    #[serde(default = "default_compactor_bloom_bits")]
    bloom_bits: u64,
    #[serde(default)]
    trusted_touch_writers: Vec<String>,
}

const fn default_compactor_poll_seconds() -> u64 {
    DEFAULT_COMPACTOR_POLL_SECONDS
}

const fn default_compactor_timestamp_ttl() -> u64 {
    DEFAULT_COMPACTOR_TIMESTAMP_TTL
}

const fn default_compactor_bloom_bits() -> u64 {
    DEFAULT_COMPACTOR_BLOOM_BITS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawGcToml {
    holder: String,
    #[serde(default = "default_gc_lease_term")]
    lease_term: u64,
    #[serde(default = "default_gc_lease_margin")]
    lease_margin: u64,
    #[serde(default = "default_gc_sweep_seconds")]
    sweep_seconds: u64,
}

const fn default_gc_lease_term() -> u64 {
    DEFAULT_GC_LEASE_TERM
}

const fn default_gc_lease_margin() -> u64 {
    DEFAULT_GC_LEASE_MARGIN
}

const fn default_gc_sweep_seconds() -> u64 {
    DEFAULT_GC_SWEEP_SECONDS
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
    catalog: Option<RawCatalogToml>,
    compactor: Option<RawCompactorToml>,
    gc: Option<RawGcToml>,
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
        issuers.push(decode_hex_field("issuers[]", &digits)?);
    }

    let cache = raw.cache.map(|c| CacheConfig {
        directory: c.directory,
        limit: c.limit,
        grace: c.grace,
        token_file: c.token_file,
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
            max_inodes: c.max_inodes,
            token_file: c.token_file,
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
            selector: exp.selector,
            freshness: exp.freshness,
            quota_bytes: exp.quota_bytes,
            allow_dangling: exp.allow_dangling,
        });
    }

    let timing = raw
        .timing
        .map_or_else(CatalogTiming::standard, |t| CatalogTiming {
            writer_ttl: t.writer_ttl,
            reader_ttl: t.reader_ttl,
            list_lag: t.list_lag,
            grace: t.grace,
            variant_ttl: t.variant_ttl,
        });

    let gateway = raw.gateway.map(|g| GatewayListen {
        address: g.address,
        tls_cert: g.tls_cert,
        tls_key: g.tls_key,
        max_pack: g.max_pack,
        default_selector: g.default_selector,
        max_scan_limit: g.max_scan_limit,
        access_touch_token_file: g.access_touch_token_file,
        admin_address: g.admin_address,
        read_only: g.read_only,
        max_replay_entries: g.max_replay_entries,
        staging_dir: g.staging_dir,
        loopback_nix_address: g.loopback_nix_address,
        write_gateway: g.write_gateway,
        surface_bearer_tokens: g.surface_bearer_tokens,
        public_url: g.public_url,
        max_surface_upload_bytes: g.max_surface_upload_bytes,
        http1_header_read_timeout_secs: g.http1_header_read_timeout_secs,
        http2_keep_alive_interval_secs: g.http2_keep_alive_interval_secs,
        http2_keep_alive_timeout_secs: g.http2_keep_alive_timeout_secs,
        store_request_timeout_secs: g.store_request_timeout_secs,
        max_concurrent_connections: g.max_concurrent_connections,
        pack_cache_bytes: g.pack_cache_bytes,
        shard_cache_bytes: g.shard_cache_bytes,
        replay_max_skew_secs: g.replay_max_skew_secs,
        nix_signing_key_file: g.nix_signing_key_file,
    });

    let catalog = match raw.catalog {
        None => None,
        Some(c) => {
            let catalog_id = decode_hex_field("catalog.catalogId", &c.catalog_id)?;
            let mut snapshot_keys = Vec::with_capacity(c.snapshot_keys.len());
            for k in c.snapshot_keys {
                snapshot_keys.push(decode_hex_field("catalog.snapshotKeys[]", &k)?);
            }
            let mut ts_keys = Vec::with_capacity(c.ts_keys.len());
            for k in c.ts_keys {
                ts_keys.push(decode_hex_field("catalog.tsKeys[]", &k)?);
            }
            let mut quorum_rules = Vec::with_capacity(c.quorum_rules.len());
            for r in c.quorum_rules {
                let mut endorsers = Vec::with_capacity(r.authorized_endorsers.len());
                for k in r.authorized_endorsers {
                    endorsers.push(decode_hex_field(
                        "catalog.quorumRules[].authorizedEndorsers[]",
                        &k,
                    )?);
                }
                quorum_rules.push(QuorumRuleConfig {
                    label_key: r.label_key.into_bytes(),
                    label_value: r.label_value.into_bytes(),
                    authorized_endorsers: endorsers,
                    threshold: r.threshold,
                });
            }
            let mut routes = Vec::with_capacity(c.routes.len());
            for rt in c.routes {
                routes.push(StoreRouteConfig {
                    prefix: rt.prefix.into_bytes(),
                    cred: rt.cred,
                    bucket: rt.bucket,
                    mode: parse_route_mode("catalog.routes[].mode", &rt.mode)?,
                });
            }
            Some(CatalogConfig {
                catalog_id,
                snapshot_keys,
                ts_keys,
                compact_lease_term: c.compact_lease_term,
                compact_lease_margin: c.compact_lease_margin,
                min_freshness: c.min_freshness,
                quorum_rules,
                routes,
            })
        }
    };

    let compactor = raw.compactor.map(|c| CompactorConfig {
        holder: c.holder,
        snapshot_key_file: c.snapshot_key_file,
        ts_key_file: c.ts_key_file,
        poll_seconds: c.poll_seconds,
        timestamp_ttl: c.timestamp_ttl,
        bloom_bits: c.bloom_bits,
        trusted_touch_writers: c
            .trusted_touch_writers
            .into_iter()
            .map(String::into_bytes)
            .collect(),
    });

    let gc = raw.gc.map(|g| GcConfig {
        holder: g.holder,
        lease_term: g.lease_term,
        lease_margin: g.lease_margin,
        sweep_seconds: g.sweep_seconds,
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
        catalog,
        compactor,
        gc,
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
defaultSelector = "tier:10:origin.env=prod;fresh:strict:60"
maxScanLimit = 500
accessTouchTokenFile = "/etc/terrane/touch.token"
loopbackNixAddress = "127.0.0.1:8090"
writeGateway = "https://gw.internal:8443"
surfaceBearerTokens = "/etc/terrane/bearer.json"
publicUrl = "https://cache.example.org"
maxSurfaceUploadBytes = 4294967296

[catalog]
catalogId = "42424242424242424242424242424242"
snapshotKeys = ["0202020202020202020202020202020202020202020202020202020202020202"]
tsKeys = ["0303030303030303030303030303030303030303030303030303030303030303"]
compactLeaseTerm = 300
compactLeaseMargin = 30
minFreshness = 120

[compactor]
holder = "compactor-1"
snapshotKeyFile = "/etc/terrane/snap.key"
tsKeyFile = "/etc/terrane/ts.key"

[gc]
holder = "gc-1"
"#;
        let parsed = parse_config_toml(toml_text);
        assert!(parsed.is_ok(), "unexpected parse error: {parsed:?}");
        if let Ok(cfg) = parsed {
            assert_eq!(problems(&cfg), Vec::new());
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

    #[test]
    fn json_omits_cache_and_parses_gateway_tuning_and_ipv6_tier() {
        let json_val = serde_json::json!({
            "tiers": [
                {"kind": "gateway", "location": "https://[::1]:8443/", "home": true}
            ],
            "issuers": ["0101010101010101010101010101010101010101010101010101010101010101"],
            "exposures": []
        });
        let Ok(cfg) = parse_config_json(&json_val) else {
            panic!("parse json without cache");
        };
        assert!(cfg.cache.is_none());
        assert_eq!(problems(&cfg), Vec::new());

        let tuning_toml = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]

[[tiers]]
kind = "directory"
location = "file:///var/lib/terrane/store"
home = true

[gateway]
address = "127.0.0.1:8443"
http1HeaderReadTimeoutSecs = 20
http2KeepAliveIntervalSecs = 45
http2KeepAliveTimeoutSecs = 10
storeRequestTimeoutSecs = 60
maxConcurrentConnections = 2048
packCacheBytes = 134217728
shardCacheBytes = 33554432
replayMaxSkewSecs = 600
"#;
        let Ok(tuned) = parse_config_toml(tuning_toml) else {
            panic!("parse tuned toml");
        };
        assert_eq!(problems(&tuned), Vec::new());
        let Some(gw) = tuned.gateway.as_ref() else {
            panic!("missing gateway");
        };
        assert_eq!(gw.http1_header_read_timeout_secs, Some(20));
        assert_eq!(gw.http2_keep_alive_interval_secs, Some(45));
        assert_eq!(gw.http2_keep_alive_timeout_secs, Some(10));
        assert_eq!(gw.store_request_timeout_secs, Some(60));
        assert_eq!(gw.max_concurrent_connections, Some(2048));
        assert_eq!(gw.pack_cache_bytes, Some(134_217_728));
        assert_eq!(gw.shard_cache_bytes, Some(33_554_432));
        assert_eq!(gw.replay_max_skew_secs, Some(600));
    }

    #[test]
    fn rejects_duplicate_compactor_keys_gateway_home_and_zero_tuning() {
        let toml_text = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]

[[tiers]]
kind = "gateway"
location = "https://[::1]:8443/"
home = true

[gateway]
address = "127.0.0.1:8443"
packCacheBytes = 0

[compactor]
holder = "c1"
snapshotKeyFile = "/etc/terrane/shared.key"
tsKeyFile = "/etc/terrane/shared.key"
"#;
        let Ok(cfg) = parse_config_toml(toml_text) else {
            panic!("parse");
        };
        let found = problems(&cfg);
        assert!(found.contains(&crate::schema::Problem::DuplicateCompactorKeyFile));
        assert!(found.contains(&crate::schema::Problem::GatewayHomeTier(
            "https://[::1]:8443/".to_owned()
        )));
        assert!(found.contains(&crate::schema::Problem::ZeroGatewayTuning(
            "packCacheBytes".to_owned()
        )));
    }

    #[test]
    fn parses_allow_dangling_for_nix_and_rejects_on_non_nix_and_relative_signing_key() {
        let valid_toml = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]

[[tiers]]
kind = "directory"
location = "file:///var/lib/terrane/store"
home = true

[gateway]
address = "127.0.0.1:8443"
nixSigningKeyFile = "/etc/terrane/nix-signing.key"

[[exposures]]
view = "heads/nix"
surface = "nix"
endpoint = "127.0.0.1:8443"
reader = "following"
writer = "onFsync"
tokenFile = "/etc/terrane/nix.token"
allowDangling = true
"#;
        let Ok(cfg) = parse_config_toml(valid_toml) else {
            panic!("parse valid nix config");
        };
        assert_eq!(problems(&cfg), Vec::new());
        assert!(cfg.exposures[0].allow_dangling);
        assert_eq!(
            cfg.gateway
                .as_ref()
                .and_then(|g| g.nix_signing_key_file.as_deref()),
            Some("/etc/terrane/nix-signing.key")
        );

        let invalid_toml = r#"
issuers = ["0101010101010101010101010101010101010101010101010101010101010101"]

[[tiers]]
kind = "directory"
location = "file:///var/lib/terrane/store"
home = true

[gateway]
address = "127.0.0.1:8443"
nixSigningKeyFile = "relative/signing.key"

[[exposures]]
view = "heads/reapi"
surface = "reapi"
endpoint = "127.0.0.1:8443"
reader = "following"
writer = "onFsync"
tokenFile = "/etc/terrane/reapi.token"
allowDangling = true
"#;
        let Ok(bad_cfg) = parse_config_toml(invalid_toml) else {
            panic!("parse invalid nix config");
        };
        let found = problems(&bad_cfg);
        assert!(found.contains(&crate::schema::Problem::AllowDanglingNotNix(
            "127.0.0.1:8443".to_owned()
        )));
        assert!(
            found.contains(&crate::schema::Problem::BadNixSigningKeyFile(
                "relative/signing.key".to_owned()
            ))
        );
    }
}
