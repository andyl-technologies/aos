//! Replays the checked-in Hub Lean conformance vectors from `formal/hub/vectors/`
//! against `aos-hub-model`'s production APIs.
//!
//! Each covered suite loads its checked-in JSON vector array directly from disk
//! (supporting both Bazel runfiles under `formal/hub/vectors` and Cargo runs
//! via `CARGO_MANIFEST_DIR`), replays every applicable vector against the
//! corresponding `aos_hub_model` types and functions, accumulates every mismatch
//! into a single report, and asserts both zero mismatches and exact
//! replayed/skipped counts so vectors cannot be silently dropped.
//!
//! # Covered suites (179 replayed, 36 explicitly accounted skips)
//!
//! - `semver.json` (13/13) — [`CanonicalSemver`]
//! - `retention-requirement.json` (14/14) — [`RetentionSemverRequirement`]
//! - `retention-document.json` (10/10) — [`RetentionSelectorDocument`],
//!   [`RetentionSelectorDocument::canonicalize`],
//!   [`RetentionSelectorDocument::to_canonical_json`], and
//!   [`validate_canonical_retention_selector_json`]
//! - `http-headers.json` (14/14) — `delivery_http` header classification,
//!   [`EntityTag`], [`EntityTagCondition`], [`HttpTimestamp`], [`ConnectionOptions`]
//! - `http-range.json` (14/14) — [`SingleByteRange`]
//! - `http-evaluate.json` (14/14) — [`DeliveryObjectContext::evaluate`],
//!   [`evaluate_absent_request`], [`classify_origin_failure`],
//!   [`classify_origin_status`]
//! - `iam-allow.json` (16/16) — `domain::iam` authorization decisions
//! - `iam-scope.json` (10/10) — `domain::iam` canonical scope parsing and checks
//! - `iam-ceiling.json` (10/10) — `domain::iam` membership-management ceiling
//!   ([`grants_cover_rank`] and [`grants_cover_role`])
//! - `iam-mint.json` (10/10) — `domain::iam` credential-minting bounds
//!   ([`AuthorizationContext::try_new`] and [`allow`])
//! - `retention-select.json` (9/14; 5 skipped) — [`select_recent_releases`];
//!   skips the 5 service-layer multi-term selector cases (`"selector"` present)
//! - `route-match.json` (10/14; 4 skipped) — `delivery` path parsing, longest-prefix
//!   matching, capability classification (`op == "match"`), and hash-partition
//!   selection (`op == "partition"`); skips 4 access/authorize cases
//! - `target-decode.json` (12/14; 2 skipped) — [`RouteAdvertisementPath::parse_raw_target`],
//!   [`RouteAdvertisementBasePath::parse`], [`longest_prefix_match`], and
//!   [`classify_capability`]; skips 1 non-NFC `"identity"` normalizer case and
//!   1 four-class `"oci"` capability case (tracked in `KER-13`)
//! - `oci-path.json` (1/14; 13 skipped) — [`classify_capability`] for registry
//!   image paths; skips 13 OCI Distribution grammar, method-action, and route
//!   admission cases owned by `aos-hub-service::oci`
//! - `webhook.json` (3/15; 12 skipped) — [`backoff_secs`] (`"backoff-schedule"`),
//!   [`encode_delivery_numeric`], [`sign_delivery_numeric_bytes`], and
//!   [`verify_delivery_numeric_bytes`] (`"signature-replay"`,
//!   `"signed-bytes-cover-identity-timestamp-body"`); skips 12 delivery
//!   state-machine and posting-window cases
//! - `endpoint-origin.json` (19/19) — [`EndpointOrigin`] parsing, realm admission,
//!   request validation, and identity digest verification

use std::cmp::Ordering;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use aos_hub_model::auth::jwt::{AUTHORIZATION_CLAIMS_VERSION, BearerProvenance, Claims};
use aos_hub_model::delivery::{
    DeliveryCapability, DeliverySurfaceKind, HashRange, RouteAdvertisementBasePath,
    RouteAdvertisementPath, RouteCandidate, RouteMatchError, RoutePathError, classify_capability,
    hash_range_bucket, is_complete_hash_partition, longest_prefix_match, select_hash_range,
};
use aos_hub_model::delivery_http::{
    ByteRangeError, CanonicalOriginObjectPath, ClientRequestHeaderDisposition,
    ClientRequestHeaderStripReason, ClientRequestMetadataField, ConnectionOptions,
    ContentMutability, DeliveryMethod, DeliveryObjectContext, EntityTag, EntityTagCondition,
    EntityTagConditionError, ExactPublicationEligibility, HttpDateError, HttpTimestamp,
    IfRangeCondition, LastModifiedValidator, OriginBodyExpectation, OriginFailure,
    OriginFailureDisposition, OriginHeaderDisposition, OriginHeaderStripReason,
    OriginMetadataField, OriginStatusDisposition, PlacementAuthBoundary, RangeResolution,
    RequestDecision, RequestPreconditions, ResponsePolicy, ResponsePrivacy, SingleByteRange,
    VerifiedRepresentation, classify_client_request_header, classify_origin_failure,
    classify_origin_response_header, classify_origin_status, evaluate_absent_request,
};
use aos_hub_model::domain::iam::{
    AuthorizationContext, Permission, Role, Scope, allow, grants_cover_rank, grants_cover_role,
    role_grants, token_allows,
};
use aos_hub_model::endpoint::{
    DeliveryHost, DeliveryScheme, EndpointAdmitError, EndpointOrigin, EndpointOriginError,
    EndpointPosture, EndpointRealm, TlsEndpointIdentity,
};
use aos_hub_model::retention::{
    CanonicalGitObjectId, CanonicalSemver, ChannelTargetDocument, ComparatorOperator,
    GitObjectIdAlgorithm, RecentReleaseError, RecentReleasesDocument, RetentionRequirementError,
    RetentionSelectorDocument, RetentionSelectorError, RetentionSemverRequirement,
    SemverSelectorDocument, VerifiedRelease, select_recent_releases,
    validate_canonical_retention_selector_json,
};
use aos_hub_model::webhook::{
    backoff_secs, encode_delivery_numeric, sign_body, sign_delivery_numeric_bytes,
    verify_delivery_numeric_bytes,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const EXPECTED_TOTAL_REPLAYED: usize = 179;
const EXPECTED_TOTAL_SKIPPED: usize = 36;

#[derive(Default)]
struct SuiteCounts {
    replayed: usize,
    skipped: usize,
}

impl SuiteCounts {
    fn accumulate(&mut self, other: SuiteCounts) {
        self.replayed += other.replayed;
        self.skipped += other.skipped;
    }
}

fn vectors_root() -> PathBuf {
    let runfiles_dir = PathBuf::from("formal/hub/vectors");
    if runfiles_dir.is_dir() {
        return runfiles_dir;
    }

    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let cargo_dir = PathBuf::from(manifest_dir).join("../../../formal/hub/vectors");
        if cargo_dir.is_dir() {
            return cargo_dir;
        }
    }

    runfiles_dir
}

fn load_vectors(root: &Path, filename: &str) -> Vec<Value> {
    let path = root.join(filename);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read vector file {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("failed to parse vector file {}: {err}", path.display()))
}

fn record_comparison(
    failures: &mut Vec<String>,
    suite: &str,
    case_name: &str,
    expected: &Value,
    actual: &Value,
) {
    if actual != expected {
        failures.push(format!(
            "{suite}/{case_name}:\n  expected: {expected}\n  actual:   {actual}"
        ));
    }
}

#[test]
fn replays_all_hub_model_formal_conformance_vectors() {
    let root = vectors_root();
    assert!(
        root.is_dir(),
        "formal Hub vectors directory not found at {}",
        root.display()
    );

    let mut totals = SuiteCounts::default();
    let mut failures = Vec::new();

    let semver = replay_semver(&root, &mut failures);
    assert_eq!((semver.replayed, semver.skipped), (13, 0), "semver.json");
    totals.accumulate(semver);

    let retention_req = replay_retention_requirement(&root, &mut failures);
    assert_eq!(
        (retention_req.replayed, retention_req.skipped),
        (14, 0),
        "retention-requirement.json"
    );
    totals.accumulate(retention_req);

    let retention_doc = replay_retention_document(&root, &mut failures);
    assert_eq!(
        (retention_doc.replayed, retention_doc.skipped),
        (10, 0),
        "retention-document.json"
    );
    totals.accumulate(retention_doc);

    let http_headers = replay_http_headers(&root, &mut failures);
    assert_eq!(
        (http_headers.replayed, http_headers.skipped),
        (14, 0),
        "http-headers.json"
    );
    totals.accumulate(http_headers);

    let http_range = replay_http_range(&root, &mut failures);
    assert_eq!(
        (http_range.replayed, http_range.skipped),
        (14, 0),
        "http-range.json"
    );
    totals.accumulate(http_range);

    let http_evaluate = replay_http_evaluate(&root, &mut failures);
    assert_eq!(
        (http_evaluate.replayed, http_evaluate.skipped),
        (14, 0),
        "http-evaluate.json"
    );
    totals.accumulate(http_evaluate);

    let iam_allow = replay_iam_allow(&root, &mut failures);
    assert_eq!(
        (iam_allow.replayed, iam_allow.skipped),
        (16, 0),
        "iam-allow.json"
    );
    totals.accumulate(iam_allow);

    let iam_scope = replay_iam_scope(&root, &mut failures);
    assert_eq!(
        (iam_scope.replayed, iam_scope.skipped),
        (10, 0),
        "iam-scope.json"
    );
    totals.accumulate(iam_scope);

    let iam_ceiling = replay_iam_ceiling(&root, &mut failures);
    assert_eq!(
        (iam_ceiling.replayed, iam_ceiling.skipped),
        (10, 0),
        "iam-ceiling.json"
    );
    totals.accumulate(iam_ceiling);

    let iam_mint = replay_iam_mint(&root, &mut failures);
    assert_eq!(
        (iam_mint.replayed, iam_mint.skipped),
        (10, 0),
        "iam-mint.json"
    );
    totals.accumulate(iam_mint);

    let retention_select = replay_retention_select(&root, &mut failures);
    assert_eq!(
        (retention_select.replayed, retention_select.skipped),
        (9, 5),
        "retention-select.json"
    );
    totals.accumulate(retention_select);

    let route_match = replay_route_match(&root, &mut failures);
    assert_eq!(
        (route_match.replayed, route_match.skipped),
        (10, 4),
        "route-match.json"
    );
    totals.accumulate(route_match);

    let target_decode = replay_target_decode(&root, &mut failures);
    assert_eq!(
        (target_decode.replayed, target_decode.skipped),
        (12, 2),
        "target-decode.json"
    );
    totals.accumulate(target_decode);

    let oci_path = replay_oci_path(&root, &mut failures);
    assert_eq!(
        (oci_path.replayed, oci_path.skipped),
        (1, 13),
        "oci-path.json"
    );
    totals.accumulate(oci_path);

    let webhook = replay_webhook(&root, &mut failures);
    assert_eq!((webhook.replayed, webhook.skipped), (3, 12), "webhook.json");
    totals.accumulate(webhook);

    let endpoint_origin = replay_endpoint_origin(&root, &mut failures);
    assert_eq!(
        (endpoint_origin.replayed, endpoint_origin.skipped),
        (19, 0),
        "endpoint-origin.json"
    );
    totals.accumulate(endpoint_origin);

    assert!(
        failures.is_empty(),
        "{} vector mismatch(es) out of {} replayed:\n{}",
        failures.len(),
        totals.replayed,
        failures.join("\n\n")
    );
    assert_eq!(
        totals.replayed, EXPECTED_TOTAL_REPLAYED,
        "expected exact replayed vector count"
    );
    assert_eq!(
        totals.skipped, EXPECTED_TOTAL_SKIPPED,
        "expected exact accounted skipped vector count"
    );
}

// ---------------------------------------------------------------------------
// 1. semver.json
// ---------------------------------------------------------------------------

fn replay_semver(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "semver.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let actual = match input["op"].as_str().expect("semver op") {
            "parse" => {
                let raw = input["value"].as_str().expect("semver value");
                match CanonicalSemver::parse(raw) {
                    Ok(parsed) => {
                        let canonical = parsed.canonical();
                        let version = canonical
                            .split_once('+')
                            .map_or(canonical, |(precedence, _build)| precedence);
                        json!({
                            "canonical": canonical,
                            "is_prerelease": parsed.is_prerelease(),
                            "version": version,
                        })
                    }
                    Err(_) => json!({ "error": "invalid" }),
                }
            }
            "compare" => {
                let left = input["left"].as_str().expect("left");
                let right = input["right"].as_str().expect("right");
                match (CanonicalSemver::parse(left), CanonicalSemver::parse(right)) {
                    (Ok(left), Ok(right)) => {
                        json!({ "ordering": ordering_str(left.cmp_precedence(&right)) })
                    }
                    _ => json!({ "error": "invalid" }),
                }
            }
            "chain" => {
                let parsed: Result<Vec<CanonicalSemver>, _> = input["values"]
                    .as_array()
                    .expect("chain values")
                    .iter()
                    .map(|value| CanonicalSemver::parse(value.as_str().expect("value str")))
                    .collect();
                match parsed {
                    Ok(values) => {
                        let orderings: Vec<&str> = values
                            .windows(2)
                            .map(|pair| ordering_str(pair[0].cmp_precedence(&pair[1])))
                            .collect();
                        json!({ "orderings": orderings })
                    }
                    Err(_) => json!({ "error": "invalid" }),
                }
            }
            other => panic!("unexpected semver op: {other}"),
        };

        record_comparison(failures, "semver", name, expected, &actual);
    }

    counts
}

fn ordering_str(ordering: Ordering) -> &'static str {
    match ordering {
        Ordering::Less => "less",
        Ordering::Equal => "equal",
        Ordering::Greater => "greater",
    }
}

// ---------------------------------------------------------------------------
// 2. retention-requirement.json
// ---------------------------------------------------------------------------

fn replay_retention_requirement(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "retention-requirement.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];
        let expression = input["expression"].as_str().expect("expression");

        let actual = match RetentionSemverRequirement::parse(expression) {
            Ok(requirement) => {
                let conjunctions: Vec<Vec<Value>> = requirement
                    .conjunctions()
                    .iter()
                    .map(|conjunction| {
                        conjunction
                            .iter()
                            .map(|comparator| {
                                json!({
                                    "operator": comparator_operator_str(comparator.operator()),
                                    "version": comparator.version().canonical(),
                                })
                            })
                            .collect()
                    })
                    .collect();
                let matches: Vec<bool> = input["candidates"]
                    .as_array()
                    .expect("candidates")
                    .iter()
                    .map(|candidate| {
                        let version = CanonicalSemver::parse(
                            candidate["version"].as_str().expect("candidate version"),
                        )
                        .expect("valid candidate semver");
                        let include_prereleases = candidate["include_prereleases"]
                            .as_bool()
                            .expect("include_prereleases");
                        requirement.matches(&version, include_prereleases)
                    })
                    .collect();
                json!({
                    "canonical": requirement.canonical(),
                    "conjunctions": conjunctions,
                    "matches": matches,
                })
            }
            Err(error) => json!({ "error": retention_requirement_error_str(&error) }),
        };

        record_comparison(failures, "retention-requirement", name, expected, &actual);
    }

    counts
}

fn comparator_operator_str(operator: ComparatorOperator) -> &'static str {
    match operator {
        ComparatorOperator::Less => "<",
        ComparatorOperator::LessOrEqual => "<=",
        ComparatorOperator::Equal => "=",
        ComparatorOperator::Greater => ">",
        ComparatorOperator::GreaterOrEqual => ">=",
    }
}

fn retention_requirement_error_str(error: &RetentionRequirementError) -> &'static str {
    match error {
        RetentionRequirementError::EmptyExpression => "empty_expression",
        RetentionRequirementError::EmptyConjunction => "empty_conjunction",
        RetentionRequirementError::EmptyComparator => "empty_comparator",
        RetentionRequirementError::InvalidWhitespace => "invalid_whitespace",
        RetentionRequirementError::MissingOperator => "missing_operator",
        RetentionRequirementError::OperatorWhitespace => "operator_whitespace",
        RetentionRequirementError::BuildMetadata => "build_metadata",
        RetentionRequirementError::InvalidVersion { .. } => "invalid_version",
    }
}

// ---------------------------------------------------------------------------
// 3. http-headers.json
// ---------------------------------------------------------------------------

fn replay_http_headers(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "http-headers.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let actual = match input["op"].as_str().expect("http-headers op") {
            "classify" => replay_http_header_classify(input),
            "condition" => replay_http_condition(input),
            "date" => replay_http_date(input),
            "if_range" => replay_http_if_range(input),
            other => panic!("unexpected http-headers op: {other}"),
        };

        record_comparison(failures, "http-headers", name, expected, &actual);
    }

    counts
}

fn replay_http_header_classify(input: &Value) -> Value {
    let connection_values: Vec<&str> = input["connection"]
        .as_array()
        .expect("connection")
        .iter()
        .map(|entry| entry.as_str().expect("connection entry"))
        .collect();
    let options = ConnectionOptions::parse(&connection_values).expect("valid connection options");
    let direction = input["direction"].as_str().expect("direction");
    let names = input["names"].as_array().expect("names");

    let dispositions: Vec<Value> = names
        .iter()
        .map(|entry| {
            let header_name = entry.as_str().expect("header name");
            match direction {
                "client_request" => match classify_client_request_header(header_name, &options) {
                    ClientRequestHeaderDisposition::Parse(field) => json!({
                        "name": header_name,
                        "parse": client_request_field_str(field),
                    }),
                    ClientRequestHeaderDisposition::Strip(reason) => json!({
                        "name": header_name,
                        "strip": client_request_strip_str(reason),
                    }),
                },
                "origin_response" => match classify_origin_response_header(header_name, &options) {
                    OriginHeaderDisposition::Verify(field) => json!({
                        "name": header_name,
                        "verify": origin_metadata_field_str(field),
                    }),
                    OriginHeaderDisposition::Strip(reason) => json!({
                        "name": header_name,
                        "strip": origin_header_strip_str(reason),
                    }),
                },
                other => panic!("unexpected header direction: {other}"),
            }
        })
        .collect();

    json!({ "dispositions": dispositions })
}

fn replay_http_condition(input: &Value) -> Value {
    let raw = input["value"].as_str().expect("condition value");
    match EntityTagCondition::parse(raw) {
        Ok(condition) => {
            let canonical =
                String::from_utf8(condition.to_header_bytes()).expect("utf-8 canonical condition");
            let rendered = match &condition {
                EntityTagCondition::Any => json!("*"),
                EntityTagCondition::Tags(tags) => {
                    Value::Array(tags.iter().map(etag_json).collect())
                }
            };
            json!({
                "canonical": canonical,
                "condition": rendered,
            })
        }
        Err(error) => json!({ "error": entity_tag_condition_error_str(error) }),
    }
}

fn replay_http_date(input: &Value) -> Value {
    let now = HttpTimestamp::from_unix_seconds(input["now"].as_i64().expect("now"))
        .expect("representable now timestamp");
    let raw = input["value"].as_str().expect("date value");
    match HttpTimestamp::parse_http_date(raw, now) {
        Ok(timestamp) => json!({
            "canonical": timestamp.to_http_date(),
            "timestamp": timestamp.unix_seconds(),
        }),
        Err(error) => json!({ "error": http_date_error_str(error) }),
    }
}

fn replay_http_if_range(input: &Value) -> Value {
    let now = HttpTimestamp::from_unix_seconds(input["now"].as_i64().expect("now"))
        .expect("representable now timestamp");
    let raw = input["value"].as_str().expect("if_range value");

    if let Ok(tag) = EntityTag::parse(raw) {
        let condition = IfRangeCondition::EntityTag(tag);
        if let IfRangeCondition::EntityTag(tag) = condition {
            return json!({ "etag": etag_json(&tag) });
        }
    }

    match HttpTimestamp::parse_http_date(raw, now) {
        Ok(date) => {
            let condition = IfRangeCondition::Date(date);
            if let IfRangeCondition::Date(date) = condition {
                json!({ "date": date.unix_seconds() })
            } else {
                unreachable!()
            }
        }
        Err(error) => json!({ "error": http_date_error_str(error) }),
    }
}

fn etag_json(tag: &EntityTag) -> Value {
    let opaque = std::str::from_utf8(tag.opaque()).expect("utf-8 etag opaque");
    json!({
        "opaque": opaque,
        "weak": tag.is_weak(),
    })
}

fn parse_etag_json(value: &Value) -> EntityTag {
    let opaque = value["opaque"].as_str().expect("etag opaque");
    let weak = value["weak"].as_bool().expect("etag weak");
    let raw = if weak {
        format!("W/\"{opaque}\"")
    } else {
        format!("\"{opaque}\"")
    };
    EntityTag::parse(&raw).expect("valid entity tag in vector")
}

fn client_request_field_str(field: ClientRequestMetadataField) -> &'static str {
    match field {
        ClientRequestMetadataField::Range => "range",
        ClientRequestMetadataField::IfMatch => "if-match",
        ClientRequestMetadataField::IfUnmodifiedSince => "if-unmodified-since",
        ClientRequestMetadataField::IfNoneMatch => "if-none-match",
        ClientRequestMetadataField::IfModifiedSince => "if-modified-since",
        ClientRequestMetadataField::IfRange => "if-range",
    }
}

fn client_request_strip_str(reason: ClientRequestHeaderStripReason) -> &'static str {
    match reason {
        ClientRequestHeaderStripReason::HopByHop => "hop_by_hop",
        ClientRequestHeaderStripReason::ClientCredential => "client_credential",
        ClientRequestHeaderStripReason::ForwardedIdentity => "forwarded_identity",
        ClientRequestHeaderStripReason::InvalidName => "invalid_name",
        ClientRequestHeaderStripReason::NotAllowlisted => "not_allowlisted",
    }
}

fn origin_metadata_field_str(field: OriginMetadataField) -> &'static str {
    match field {
        OriginMetadataField::AcceptRanges => "accept-ranges",
        OriginMetadataField::ContentRange => "content-range",
        OriginMetadataField::ContentLength => "content-length",
        OriginMetadataField::ContentType => "content-type",
        OriginMetadataField::Etag => "etag",
        OriginMetadataField::LastModified => "last-modified",
        OriginMetadataField::CacheControl => "cache-control",
    }
}

fn origin_header_strip_str(reason: OriginHeaderStripReason) -> &'static str {
    match reason {
        OriginHeaderStripReason::HopByHop => "hop_by_hop",
        OriginHeaderStripReason::OriginAuthentication => "origin_authentication",
        OriginHeaderStripReason::SetCookie => "set_cookie",
        OriginHeaderStripReason::Location => "location",
        OriginHeaderStripReason::InvalidName => "invalid_name",
        OriginHeaderStripReason::NotAllowlisted => "not_allowlisted",
    }
}

fn entity_tag_condition_error_str(error: EntityTagConditionError) -> &'static str {
    match error {
        EntityTagConditionError::Empty => "empty",
        EntityTagConditionError::EmptyMember => "empty_member",
        EntityTagConditionError::InvalidTag => "invalid_tag",
        EntityTagConditionError::InvalidSeparator => "invalid_separator",
    }
}

fn http_date_error_str(error: HttpDateError) -> &'static str {
    match error {
        HttpDateError::InvalidSyntax => "invalid_syntax",
        HttpDateError::InvalidCalendar => "invalid_calendar",
        HttpDateError::WeekdayMismatch => "weekday_mismatch",
        HttpDateError::OutOfRange => "out_of_range",
    }
}

// ---------------------------------------------------------------------------
// 4. http-range.json
// ---------------------------------------------------------------------------

fn replay_http_range(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "http-range.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let raw_range = input["range"].as_str().expect("range");
        let complete_length = input["complete_length"].as_u64().expect("complete_length");

        let actual = match SingleByteRange::parse(raw_range) {
            Ok(parsed) => {
                let parsed_json = single_byte_range_json(parsed);
                match parsed.resolve(complete_length) {
                    RangeResolution::Partial(interval) => json!({
                        "end": interval.end(),
                        "length": interval.length(),
                        "parsed": parsed_json,
                        "resolution": "partial",
                        "start": interval.start(),
                    }),
                    RangeResolution::Unsatisfiable { complete_length } => json!({
                        "complete_length": complete_length,
                        "parsed": parsed_json,
                        "resolution": "unsatisfiable",
                    }),
                }
            }
            Err(error) => json!({ "error": byte_range_error_str(error) }),
        };

        record_comparison(failures, "http-range", name, expected, &actual);
    }

    counts
}

fn single_byte_range_json(range: SingleByteRange) -> Value {
    match range {
        SingleByteRange::Closed { start, end } => json!({
            "closed": { "start": start, "end": end }
        }),
        SingleByteRange::From { start } => json!({
            "from": { "start": start }
        }),
        SingleByteRange::Suffix { length } => json!({
            "suffix": { "length": length }
        }),
    }
}

fn parse_single_byte_range_json(value: &Value) -> Option<SingleByteRange> {
    if value.is_null() {
        return None;
    }
    let obj = value.as_object().expect("range object");
    if let Some(closed) = obj.get("closed") {
        Some(SingleByteRange::Closed {
            start: closed["start"].as_u64().expect("closed start"),
            end: closed["end"].as_u64().expect("closed end"),
        })
    } else if let Some(from) = obj.get("from") {
        Some(SingleByteRange::From {
            start: from["start"].as_u64().expect("from start"),
        })
    } else if let Some(suffix) = obj.get("suffix") {
        Some(SingleByteRange::Suffix {
            length: suffix["length"].as_u64().expect("suffix length"),
        })
    } else {
        panic!("unexpected range json: {value}");
    }
}

fn byte_range_error_str(error: ByteRangeError) -> &'static str {
    match error {
        ByteRangeError::UnsupportedUnit => "unsupported_unit",
        ByteRangeError::Empty => "empty",
        ByteRangeError::MultipleRanges => "multiple_ranges",
        ByteRangeError::InternalWhitespace => "internal_whitespace",
        ByteRangeError::MissingDash => "missing_dash",
        ByteRangeError::InvalidNumber => "invalid_number",
        ByteRangeError::Reversed => "reversed",
    }
}

// ---------------------------------------------------------------------------
// 5. http-evaluate.json
// ---------------------------------------------------------------------------

fn replay_http_evaluate(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "http-evaluate.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let actual = match input.get("op").and_then(Value::as_str) {
            Some("origin_failure") => {
                let failure = parse_origin_failure(&input["failure"]);
                let disposition = classify_origin_failure(failure);
                json!({
                    "client_status": disposition.client_status(),
                    "disposition": origin_failure_disposition_str(disposition),
                })
            }
            Some("origin_status") => {
                let status = input["status"].as_u64().expect("origin status") as u16;
                let expected_body = match input["expected"].as_str().expect("expected body") {
                    "full" => OriginBodyExpectation::Full,
                    "partial" => OriginBodyExpectation::Partial,
                    other => panic!("unexpected origin body expectation: {other}"),
                };
                let context = dummy_object_context(
                    VerifiedRepresentation::new(
                        1000,
                        EntityTag::parse("\"v1\"").expect("etag"),
                        None,
                        "application/octet-stream",
                        ContentMutability::Immutable,
                    )
                    .expect("representation"),
                );
                let disposition = match classify_origin_status(status, expected_body, &context) {
                    OriginStatusDisposition::AcceptFull { .. } => "accept_full",
                    OriginStatusDisposition::AcceptPartial { .. } => "accept_partial",
                    OriginStatusDisposition::Failure(failure_disp) => {
                        origin_failure_disposition_str(failure_disp)
                    }
                };
                json!({ "disposition": disposition })
            }
            Some(other) => panic!("unexpected http-evaluate op: {other}"),
            None => replay_http_request_evaluation(input),
        };

        record_comparison(failures, "http-evaluate", name, expected, &actual);
    }

    counts
}

fn replay_http_request_evaluation(input: &Value) -> Value {
    let method =
        DeliveryMethod::parse(input["method"].as_str().expect("method")).expect("valid method");
    let privacy = match input["privacy"].as_str().expect("privacy") {
        "public" => ResponsePrivacy::Public,
        "private" => ResponsePrivacy::Private,
        other => panic!("unexpected privacy: {other}"),
    };
    let policy = ResponsePolicy::new(privacy);
    let preconditions = parse_preconditions(&input["preconditions"]);
    let range = parse_single_byte_range_json(&input["range"]);

    let evaluated_json = if input["representation"].is_null() {
        let evaluated = evaluate_absent_request(method, &preconditions, range, policy);
        evaluated_response_json(&evaluated)
    } else {
        let rep_val = &input["representation"];
        let complete_length = rep_val["complete_length"]
            .as_u64()
            .expect("complete_length");
        let etag = parse_etag_json(&rep_val["etag"]);
        let last_modified = if rep_val["last_modified"].is_null() {
            None
        } else {
            let lm = &rep_val["last_modified"];
            let timestamp = HttpTimestamp::from_unix_seconds(
                lm["timestamp"].as_i64().expect("last_modified timestamp"),
            )
            .expect("valid last_modified timestamp");
            let strong = lm["strong_for_if_range"]
                .as_bool()
                .expect("strong_for_if_range");
            Some(LastModifiedValidator::new(timestamp, strong))
        };
        let mutability = match rep_val["mutability"].as_str().expect("mutability") {
            "immutable" => ContentMutability::Immutable,
            "mutable" => ContentMutability::Mutable,
            other => panic!("unexpected mutability: {other}"),
        };
        let representation = VerifiedRepresentation::new(
            complete_length,
            etag,
            last_modified,
            "application/octet-stream",
            mutability,
        )
        .expect("valid representation");
        let context = dummy_object_context(representation);
        let evaluated = context.evaluate(method, &preconditions, range, policy);
        evaluated_response_json(&evaluated)
    };

    evaluated_json
}

fn evaluated_response_json(
    evaluated: &aos_hub_model::delivery_http::EvaluatedResponse<'_>,
) -> Value {
    let decision = evaluated.decision();
    let meta = evaluated.response_metadata();
    let mut out = Map::new();

    match decision {
        RequestDecision::ServeFull { .. } => {
            out.insert("decision".into(), json!("serve_full"));
        }
        RequestDecision::ServePartial { range } => {
            out.insert("decision".into(), json!("serve_partial"));
            out.insert(
                "range".into(),
                json!({
                    "start": range.start(),
                    "end": range.end(),
                }),
            );
        }
        RequestDecision::NotModified => {
            out.insert("decision".into(), json!("not_modified"));
        }
        RequestDecision::PreconditionFailed => {
            out.insert("decision".into(), json!("precondition_failed"));
        }
        RequestDecision::RangeNotSatisfiable { complete_length } => {
            out.insert("decision".into(), json!("range_not_satisfiable"));
            out.insert("complete_length".into(), json!(complete_length));
        }
        RequestDecision::NotFound => {
            out.insert("decision".into(), json!("not_found"));
        }
    }

    out.insert(
        "metadata".into(),
        json!({
            "accept_ranges": meta.accepts_byte_ranges(),
            "cache_control": meta.cache_control(),
            "content_length": meta.content_length(),
            "content_range": meta.content_range().map(|range| range.to_string()),
            "etag": meta.etag().map(etag_json),
            "last_modified": meta.last_modified().map(HttpTimestamp::unix_seconds),
        }),
    );
    out.insert("sends_body".into(), json!(decision.sends_body()));
    out.insert("status".into(), json!(decision.status_code()));

    Value::Object(out)
}

fn parse_preconditions(value: &Value) -> RequestPreconditions {
    let if_match = parse_entity_tag_condition_json(&value["if_match"]);
    let if_unmodified_since = value["if_unmodified_since"]
        .as_i64()
        .map(|ts| HttpTimestamp::from_unix_seconds(ts).expect("valid if_unmodified_since"));
    let if_none_match = parse_entity_tag_condition_json(&value["if_none_match"]);
    let if_modified_since = value["if_modified_since"]
        .as_i64()
        .map(|ts| HttpTimestamp::from_unix_seconds(ts).expect("valid if_modified_since"));
    let if_range = if value["if_range"].is_null() {
        None
    } else if let Some(date) = value["if_range"].get("date").and_then(Value::as_i64) {
        Some(IfRangeCondition::Date(
            HttpTimestamp::from_unix_seconds(date).expect("valid if_range date"),
        ))
    } else if let Some(etag) = value["if_range"].get("etag") {
        Some(IfRangeCondition::EntityTag(parse_etag_json(etag)))
    } else {
        panic!("unexpected if_range json: {}", value["if_range"]);
    };

    RequestPreconditions::new(
        if_match,
        if_unmodified_since,
        if_none_match,
        if_modified_since,
        if_range,
    )
    .expect("valid request preconditions")
}

fn parse_entity_tag_condition_json(value: &Value) -> Option<EntityTagCondition> {
    match value {
        Value::Null => None,
        Value::String(s) if s == "*" => Some(EntityTagCondition::Any),
        Value::Array(items) => Some(EntityTagCondition::Tags(
            items.iter().map(parse_etag_json).collect(),
        )),
        other => panic!("unexpected entity tag condition json: {other}"),
    }
}

fn parse_origin_failure(value: &Value) -> OriginFailure {
    if let Some(status) = value.get("status").and_then(Value::as_u64) {
        return OriginFailure::Status {
            status: status as u16,
        };
    }
    match value.as_str() {
        Some("connect_before_headers") => OriginFailure::ConnectBeforeHeaders,
        Some("timeout_before_headers") => OriginFailure::TimeoutBeforeHeaders,
        Some("exact_presence_mismatch") => OriginFailure::ExactPresenceMismatch,
        Some("verified_corruption") => OriginFailure::VerifiedCorruption,
        Some("after_response_started") => OriginFailure::AfterResponseStarted,
        _ => panic!("unexpected origin failure json: {value}"),
    }
}

fn origin_failure_disposition_str(disposition: OriginFailureDisposition) -> &'static str {
    match disposition {
        OriginFailureDisposition::RetryAnotherPlacement => "retry_another_placement",
        OriginFailureDisposition::SanitizedBadGateway => "sanitized_bad_gateway",
        OriginFailureDisposition::AbortStartedResponse => "abort_started_response",
    }
}

fn dummy_object_context(representation: VerifiedRepresentation) -> DeliveryObjectContext {
    DeliveryObjectContext::new(
        RouteAdvertisementPath::parse_raw_target("/cache/object").expect("request path"),
        CanonicalOriginObjectPath::parse("nar/object").expect("origin path"),
        PlacementAuthBoundary::new("placement-1", "binding-capability-1", 1)
            .expect("placement boundary"),
        ExactPublicationEligibility::new(1, 1).expect("eligibility"),
        representation,
    )
}

// ---------------------------------------------------------------------------
// 6. iam-allow.json
// ---------------------------------------------------------------------------

fn replay_iam_allow(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "iam-allow.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let grants = parse_iam_grants(&input["grants"]);
        let permission = Permission::parse(input["permission"].as_str().expect("permission"))
            .expect("valid permission");

        let actual = match parse_iam_context(input) {
            None => json!({ "context": "malformed" }),
            Some(ctx) => {
                let allowed = allow(&grants, permission, &ctx);
                let justification = grants
                    .iter()
                    .find(|(scope, role)| {
                        ctx.is_covered_by(scope) && role_grants(*role).contains(&permission)
                    })
                    .map(|(scope, role)| {
                        json!({
                            "role": role.as_str(),
                            "scope": scope.as_str(),
                        })
                    });
                assert_eq!(
                    allowed,
                    justification.is_some(),
                    "iam-allow/{name}: allow() and justification witness must agree"
                );

                let mut out = Map::new();
                out.insert("allow".into(), json!(allowed));
                out.insert("context".into(), json!("ok"));
                out.insert("justification".into(), justification.unwrap_or(Value::Null));

                if let Some(token) = input.get("token") {
                    let claims = build_test_claims(
                        token["scope"].as_str().unwrap_or(""),
                        &string_vec(&token["perms"]),
                    );
                    let stored: Vec<Permission> = match token.get("stored") {
                        Some(stored_val) => parse_permissions_vec(stored_val),
                        None => parse_permissions_vec(&token["perms"]),
                    };
                    let token_ok = token_allows(&claims, permission, &ctx);
                    let authorized = token_ok && stored.contains(&permission) && allowed;
                    let effective: Vec<&str> = role_grants(Role::Owner)
                        .iter()
                        .copied()
                        .filter(|perm| {
                            token_allows(&claims, *perm, &ctx)
                                && stored.contains(perm)
                                && allow(&grants, *perm, &ctx)
                        })
                        .map(Permission::as_str)
                        .collect();

                    out.insert("authorize".into(), json!(authorized));
                    out.insert("effective".into(), json!(effective));
                    out.insert("tokenAllows".into(), json!(token_ok));
                }

                Value::Object(out)
            }
        };

        record_comparison(failures, "iam-allow", name, expected, &actual);
    }

    counts
}

// ---------------------------------------------------------------------------
// 7. iam-scope.json
// ---------------------------------------------------------------------------

fn replay_iam_scope(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "iam-scope.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let keys: Vec<Value> = input["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|entry| {
                let raw = entry.as_str().expect("key str");
                let parsed = Scope::try_parse(raw).map(|scope| scope.as_str().to_string());
                json!({
                    "key": raw,
                    "scope": parsed,
                })
            })
            .collect();

        let mut out = Map::new();
        out.insert("keys".into(), Value::Array(keys));

        if let Some(check) = input.get("check") {
            let permission = Permission::parse(check["permission"].as_str().expect("permission"))
                .expect("valid permission");
            let check_val = match parse_iam_context(check) {
                None => json!({ "context": "malformed" }),
                Some(ctx) => {
                    let grants = parse_iam_grants(&check["grants"]);
                    let grants_read: Vec<Value> = grants
                        .iter()
                        .map(|(scope, role)| {
                            json!({
                                "role": role.as_str(),
                                "scope": scope.as_str(),
                            })
                        })
                        .collect();
                    let claims = build_test_claims(
                        check["claim"].as_str().unwrap_or(""),
                        &string_vec(&check["perms"]),
                    );
                    let stored = parse_permissions_vec(&check["stored"]);

                    let allowed = allow(&grants, permission, &ctx);
                    let token_ok = token_allows(&claims, permission, &ctx);
                    let authorized = token_ok && stored.contains(&permission) && allowed;

                    json!({
                        "allow": allowed,
                        "authorize": authorized,
                        "context": "ok",
                        "grantsRead": grants_read,
                        "tokenAllows": token_ok,
                    })
                }
            };
            out.insert("check".into(), check_val);
        }

        let actual = Value::Object(out);
        record_comparison(failures, "iam-scope", name, expected, &actual);
    }

    counts
}

fn parse_iam_grants(value: &Value) -> Vec<(Scope, Role)> {
    value
        .as_array()
        .expect("grants")
        .iter()
        .filter_map(|entry| {
            let scope = Scope::try_parse(entry.get("scope")?.as_str()?)?;
            let role = Role::parse(entry.get("role")?.as_str()?)?;
            Some((scope, role))
        })
        .collect()
}

fn parse_iam_context(value: &Value) -> Option<AuthorizationContext> {
    let target = Scope::try_parse(value["target"].as_str()?)?;
    let ancestors: Option<Vec<Scope>> = value["ancestors"]
        .as_array()?
        .iter()
        .map(|entry| Scope::try_parse(entry.as_str()?))
        .collect();
    AuthorizationContext::try_new(target, ancestors?).ok()
}

fn parse_permissions_vec(value: &Value) -> Vec<Permission> {
    value
        .as_array()
        .expect("permissions array")
        .iter()
        .filter_map(|entry| Permission::parse(entry.as_str()?))
        .collect()
}

fn string_vec(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("string array")
        .iter()
        .map(|entry| entry.as_str().expect("string element").to_string())
        .collect()
}

fn build_test_claims(scope: &str, perms: &[String]) -> Claims {
    Claims {
        sub: "conformance-token".to_string(),
        owner_kind: "user".to_string(),
        owner_id: 1,
        owner_incarnation: None,
        browser_session_id_hash: None,
        scope: scope.to_string(),
        perms: perms.to_vec(),
        provenance: BearerProvenance::AccessToken,
        authz_version: AUTHORIZATION_CLAIMS_VERSION.to_string(),
        iat: 0,
        exp: 3600,
    }
}

// ---------------------------------------------------------------------------
// 7b. iam-ceiling.json
// ---------------------------------------------------------------------------

fn replay_iam_ceiling(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "iam-ceiling.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let scope_closures: Vec<(Scope, Vec<Scope>)> = input["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .map(|entry| {
                let scope = Scope::try_parse(entry["scope"].as_str().expect("scope"))
                    .expect("canonical scope");
                let ancestors: Vec<Scope> = entry["ancestors"]
                    .as_array()
                    .expect("ancestors")
                    .iter()
                    .map(|item| {
                        Scope::try_parse(item.as_str().expect("ancestor str"))
                            .expect("canonical ancestor")
                    })
                    .collect();
                (scope, ancestors)
            })
            .collect();

        let mut memberships: Vec<(u64, Scope, Role)> = input["memberships"]
            .as_array()
            .expect("memberships")
            .iter()
            .map(|entry| {
                let principal = entry["principal"].as_u64().expect("principal");
                let scope = Scope::try_parse(entry["scope"].as_str().expect("scope"))
                    .expect("canonical scope");
                let role = Role::parse(entry["role"].as_str().expect("role")).expect("valid role");
                (principal, scope, role)
            })
            .collect();

        let mut step_results = Vec::new();
        for step in input["steps"].as_array().expect("steps") {
            let op = step["op"].as_str().expect("step op");
            let actor = step["actor"].as_u64().expect("actor");
            let principal = step["principal"].as_u64().expect("principal");
            let scope =
                Scope::try_parse(step["scope"].as_str().expect("scope")).expect("canonical scope");

            let ctx = ceiling_context_for(&scope_closures, &scope);
            let actor_grants: Vec<(Scope, Role)> = memberships
                .iter()
                .filter(|(member, _, _)| *member == actor)
                .map(|(_, held_scope, held_role)| (held_scope.clone(), *held_role))
                .collect();
            let current = memberships
                .iter()
                .find(|(member, held_scope, _)| *member == principal && held_scope == &scope)
                .map(|(_, _, held_role)| *held_role);

            let refusal = match op {
                "set" => {
                    let desired =
                        Role::parse(step["role"].as_str().expect("role")).expect("valid role");
                    if !allow(&actor_grants, Permission::MembersManage, &ctx) {
                        Some("notManager")
                    } else if current
                        .is_some_and(|held| !grants_cover_rank(&actor_grants, held, &ctx))
                    {
                        Some("aboveActor")
                    } else if !grants_cover_rank(&actor_grants, desired, &ctx) {
                        Some("grantAboveActor")
                    } else if !grants_cover_role(&actor_grants, desired, &ctx) {
                        Some("exceedsAuthority")
                    } else {
                        memberships.retain(|(member, held_scope, _)| {
                            !(*member == principal && held_scope == &scope)
                        });
                        memberships.push((principal, scope, desired));
                        None
                    }
                }
                "remove" => {
                    if current.is_none() {
                        Some("noSuchMembership")
                    } else if !allow(&actor_grants, Permission::MembersManage, &ctx) {
                        Some("notManager")
                    } else if current
                        .is_some_and(|held| !grants_cover_rank(&actor_grants, held, &ctx))
                    {
                        Some("aboveActor")
                    } else {
                        memberships.retain(|(member, held_scope, _)| {
                            !(*member == principal && held_scope == &scope)
                        });
                        None
                    }
                }
                other => panic!("unexpected iam-ceiling op: {other}"),
            };

            match refusal {
                None => step_results.push(json!({ "accepted": true })),
                Some(reason) => step_results.push(json!({
                    "accepted": false,
                    "reason": reason,
                })),
            }
        }

        let final_memberships: Vec<Value> = memberships
            .iter()
            .map(|(principal, scope, role)| {
                json!({
                    "principal": principal,
                    "role": role.as_str(),
                    "scope": scope.as_str(),
                })
            })
            .collect();

        let actual = json!({
            "memberships": final_memberships,
            "steps": step_results,
        });

        record_comparison(failures, "iam-ceiling", name, expected, &actual);
    }

    counts
}

fn ceiling_context_for(closures: &[(Scope, Vec<Scope>)], scope: &Scope) -> AuthorizationContext {
    if let Some((_, ancestors)) = closures.iter().find(|(entry, _)| entry == scope) {
        return AuthorizationContext::try_new(scope.clone(), ancestors.clone())
            .expect("valid ceiling scope closure");
    }

    if scope.is_root() {
        return AuthorizationContext::instance();
    }

    AuthorizationContext::try_new(scope.clone(), vec![scope.clone(), Scope::root()])
        .expect("valid fallback scope closure")
}

// ---------------------------------------------------------------------------
// 8. retention-select.json
// ---------------------------------------------------------------------------

fn replay_retention_select(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "retention-select.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        // Service-layer multi-term retention selectors (channel targets,
        // current catalog, all_releases, release_tags) live above
        // `aos_hub_model::retention::select_recent_releases`.
        if input.get("selector").is_some() {
            counts.skipped += 1;
            continue;
        }

        counts.replayed += 1;
        let count = input["count"].as_u64().expect("count") as u32;
        let include_prereleases = input["include_prereleases"]
            .as_bool()
            .expect("include_prereleases");

        // `CanonicalGitObjectId::new` validates digest length at construction
        // time, so releases carrying malformed tag OIDs cannot enter the
        // eligible verified set.
        let releases: Vec<VerifiedRelease> = input["releases"]
            .as_array()
            .expect("releases")
            .iter()
            .filter_map(|entry| {
                let oid_val = &entry["verified_tag_oid"];
                let algorithm = match oid_val["algorithm"].as_str()? {
                    "sha1" => GitObjectIdAlgorithm::Sha1,
                    "sha256" => GitObjectIdAlgorithm::Sha256,
                    _ => return None,
                };
                let digest = hex::decode(oid_val["digest"].as_str()?).ok()?;
                let verified_tag_oid = CanonicalGitObjectId::new(algorithm, digest).ok()?;
                Some(VerifiedRelease {
                    release_id: entry["release_id"].as_u64()?,
                    tag: entry["tag"].as_str()?.to_string(),
                    verified_tag_oid,
                    tagged_at: entry["tagged_at"].as_i64()?,
                    verified: entry["verified"].as_bool()?,
                    complete_artifact_snapshot: entry["complete_artifact_snapshot"].as_bool()?,
                })
            })
            .collect();

        let actual = match select_recent_releases(&releases, count, include_prereleases) {
            Ok(selected) => {
                let ids: Vec<u64> = selected.iter().map(|release| release.release_id).collect();
                json!({ "selected": ids })
            }
            Err(RecentReleaseError::InvalidCount) => json!({ "error": "invalid_count" }),
        };

        record_comparison(failures, "retention-select", name, expected, &actual);
    }

    counts
}

// ---------------------------------------------------------------------------
// 9. route-match.json
// ---------------------------------------------------------------------------

fn replay_route_match(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "route-match.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let op = input["op"].as_str().expect("route-match op");
        match op {
            "match" => {
                counts.replayed += 1;
                let surface = match input["surface"].as_str().expect("surface") {
                    "registry" => DeliverySurfaceKind::Registry,
                    "binary_cache" => DeliverySurfaceKind::BinaryCache,
                    other => panic!("unexpected delivery surface: {other}"),
                };

                let actual = replay_route_match_case(input, surface);
                record_comparison(failures, "route-match", name, expected, &actual);
            }
            "partition" => {
                counts.replayed += 1;
                let actual = replay_route_partition_case(input);
                record_comparison(failures, "route-match", name, expected, &actual);
            }
            "access" | "authorize" => {
                // Route access posture mutations and caller-authorization
                // decisions live outside `aos_hub_model::delivery`.
                counts.skipped += 1;
            }
            other => panic!("unexpected route-match op: {other}"),
        }
    }

    counts
}

fn replay_route_partition_case(input: &Value) -> Value {
    let digest_hex = input["selector_digest"].as_str().expect("selector_digest");
    let digest_bytes = hex::decode(digest_hex).expect("hex selector_digest");
    let digest: [u8; 32] = digest_bytes.try_into().expect("32-byte selector_digest");
    let ranges: Vec<HashRange> = input["ranges"]
        .as_array()
        .expect("ranges")
        .iter()
        .map(|entry| HashRange {
            start: u32::try_from(entry["start"].as_u64().expect("range start")).expect("u32 start"),
            end: u32::try_from(entry["end"].as_u64().expect("range end")).expect("u32 end"),
        })
        .collect();
    let bucket = hash_range_bucket(&digest);
    let is_partition = is_complete_hash_partition(&ranges);
    let selected = select_hash_range(&ranges, bucket).map(|range| {
        json!({
            "start": range.start,
            "end": range.end,
        })
    });
    json!({
        "bucket": bucket,
        "is_partition": is_partition,
        "selected": selected,
    })
}

fn replay_route_match_case(input: &Value, surface: DeliverySurfaceKind) -> Value {
    let mut candidates = Vec::new();
    for route in input["routes"].as_array().expect("routes") {
        let id = route["id"].as_u64().expect("route id");
        let raw_base = route["base_path"].as_str().expect("base_path");
        match RouteAdvertisementBasePath::parse(raw_base) {
            Ok(base_path) => candidates.push(RouteCandidate {
                base_path,
                route: id,
            }),
            Err(error) => {
                return json!({
                    "error": "invalid_base_path",
                    "reason": route_path_error_str(&error),
                    "route": id,
                });
            }
        }
    }

    let request_path =
        match RouteAdvertisementPath::parse_raw_target(input["target"].as_str().expect("target")) {
            Ok(path) => path,
            Err(error) => return json!({ "error": route_path_error_str(&error) }),
        };

    match longest_prefix_match(&request_path, &candidates) {
        Err(RouteMatchError::DuplicateBasePath { base_path }) => json!({
            "base_path": base_path,
            "error": "duplicate_base_path",
        }),
        Ok(None) => json!({ "route": null }),
        Ok(Some(matched)) => {
            let capability = match classify_capability(surface, matched.relative_path) {
                DeliveryCapability::Git => "git",
                DeliveryCapability::NixCache => "nix_cache",
                DeliveryCapability::Web => "web",
            };
            json!({
                "base_path": matched.base_path.as_str(),
                "capability": capability,
                "relative_path": matched.relative_path,
                "route": *matched.route,
            })
        }
    }
}

fn route_path_error_str(error: &RoutePathError) -> &'static str {
    match error {
        RoutePathError::NotAbsolute => "not_absolute",
        RoutePathError::QueryInBasePath => "query_in_base_path",
        RoutePathError::Fragment => "fragment",
        RoutePathError::InvalidPercentEscape => "invalid_percent_escape",
        RoutePathError::EncodedAscii(_) => "encoded_ascii",
        RoutePathError::UnsafeLiteral(_) => "unsafe_literal",
        RoutePathError::InvalidUtf8 => "invalid_utf8",
        RoutePathError::TrailingSlash => "trailing_slash",
        RoutePathError::EmptySegment => "empty_segment",
        RoutePathError::DotSegment => "dot_segment",
        RoutePathError::ReservedControlNamespace => "reserved_control_namespace",
        RoutePathError::NotBelowBase => "not_below_base",
    }
}

// ---------------------------------------------------------------------------
// 10. webhook.json
// ---------------------------------------------------------------------------

fn replay_webhook(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "webhook.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        if name == "backoff-schedule" {
            counts.replayed += 1;
            let actual_schedule: Vec<i64> = input["backoff"]
                .as_array()
                .expect("backoff attempts")
                .iter()
                .map(|attempt| backoff_secs(attempt.as_i64().expect("attempt count")))
                .collect();
            let actual = json!(actual_schedule);
            record_comparison(
                failures,
                "webhook",
                name,
                &expected["backoff_secs"],
                &actual,
            );
            continue;
        }

        if name == "signature-replay" || name == "signed-bytes-cover-identity-timestamp-body" {
            counts.replayed += 1;
            let actual_verify: Vec<Value> = input["verify"]
                .as_array()
                .expect("verify array")
                .iter()
                .map(|item| {
                    let secret = item["secret"].as_str().expect("secret");
                    let tolerance = item["tolerance"].as_u64().expect("tolerance");
                    let now = item["now"].as_u64().expect("now");
                    let cap_id = item["captured"]["deliveryId"]
                        .as_u64()
                        .expect("captured id");
                    let cap_ts = item["captured"]["timestamp"].as_u64().expect("captured ts");
                    let cap_body = item["captured"]["body"].as_str().expect("captured body");
                    let pres_id = item["presented"]["deliveryId"]
                        .as_u64()
                        .expect("presented id");
                    let pres_ts = item["presented"]["timestamp"]
                        .as_u64()
                        .expect("presented ts");
                    let pres_body = item["presented"]["body"].as_str().expect("presented body");

                    let captured_bytes =
                        encode_delivery_numeric(cap_id, cap_ts, cap_body.as_bytes());
                    let presented_bytes =
                        encode_delivery_numeric(pres_id, pres_ts, pres_body.as_bytes());
                    let captured_tag = sign_delivery_numeric_bytes(
                        secret.as_bytes(),
                        cap_id,
                        cap_ts,
                        cap_body.as_bytes(),
                    );
                    let timestamped = verify_delivery_numeric_bytes(
                        secret.as_bytes(),
                        pres_id,
                        pres_ts,
                        pres_body.as_bytes(),
                        &captured_tag,
                        now,
                        tolerance,
                    );
                    let body_only = sign_body(secret, cap_body.as_bytes())
                        == sign_body(secret, pres_body.as_bytes());
                    json!({
                        "body_only": body_only,
                        "body_only_signed_bytes": hex::encode(pres_body.as_bytes()),
                        "captured_signed_bytes": hex::encode(captured_bytes),
                        "signed_bytes": hex::encode(presented_bytes),
                        "timestamped": timestamped,
                    })
                })
                .collect();
            record_comparison(
                failures,
                "webhook",
                name,
                &expected["verify"],
                &json!(actual_verify),
            );
            continue;
        }

        // Delivery state-machine transitions and posting-window admission
        // bounds belong to the worker/service runtime.
        counts.skipped += 1;
    }

    counts
}

// ---------------------------------------------------------------------------
// 11. endpoint-origin.json
// ---------------------------------------------------------------------------

fn replay_endpoint_origin(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "endpoint-origin.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        counts.replayed += 1;
        match input["op"].as_str().expect("endpoint-origin op") {
            "parse" => replay_endpoint_parse(name, input, expected, failures),
            "validate" => replay_endpoint_validate(name, input, expected, failures),
            other => panic!("unexpected endpoint-origin op: {other}"),
        }
    }

    counts
}

fn replay_endpoint_parse(name: &str, input: &Value, expected: &Value, failures: &mut Vec<String>) {
    let url = input["url"].as_str().expect("endpoint url");

    if expected.get("error").is_some() {
        let actual = match EndpointOrigin::parse(url) {
            Ok(parsed) => json!({ "unexpected_ok": parsed.canonical_origin() }),
            Err(error) => json!({ "error": endpoint_origin_error_str(&error) }),
        };
        record_comparison(failures, "endpoint-origin", name, expected, &actual);
        return;
    }

    match EndpointOrigin::parse(url) {
        Err(error) => {
            failures.push(format!(
                "endpoint-origin/{name}: unexpected parse error: {error}"
            ));
        }
        Ok(endpoint) => {
            let host_kind = match endpoint.host() {
                DeliveryHost::Dns(_) => "dns",
                DeliveryHost::Ipv4(_) => "ipv4",
                DeliveryHost::Ipv6(_) => "ipv6",
            };
            let actual_fields = json!({
                "canonical": endpoint.canonical_origin(),
                "host": endpoint.host().to_string(),
                "host_kind": host_kind,
                "port": endpoint.port(),
                "scheme": endpoint.scheme().as_str(),
            });
            let expected_fields = json!({
                "canonical": expected["canonical"],
                "host": expected["host"],
                "host_kind": expected["host_kind"],
                "port": expected["port"],
                "scheme": expected["scheme"],
            });
            record_comparison(
                failures,
                "endpoint-origin",
                name,
                &expected_fields,
                &actual_fields,
            );

            if let Some(realm_val) = input.get("realm") {
                let realm = match realm_val["boundary"].as_u64() {
                    Some(id) => EndpointRealm::Boundary(id),
                    None => EndpointRealm::PublicInternet,
                };
                let posture = EndpointPosture {
                    realm,
                    cleartext_acknowledged: realm_val["cleartext_acknowledged"]
                        .as_bool()
                        .expect("cleartext_acknowledged"),
                    protected_transport: realm_val["protected_transport"]
                        .as_bool()
                        .expect("protected_transport"),
                    anonymous_machine_only: realm_val["anonymous_machine_only"]
                        .as_bool()
                        .expect("anonymous_machine_only"),
                };
                let actual_admission = match endpoint.admit(&posture) {
                    Ok(()) => "admitted",
                    Err(EndpointAdmitError::NonGlobalLiteral) => "non_global_literal",
                    Err(EndpointAdmitError::CleartextNotAcknowledged) => {
                        "cleartext_not_acknowledged"
                    }
                    Err(EndpointAdmitError::CleartextUnprotected) => "cleartext_unprotected",
                };
                record_comparison(
                    failures,
                    "endpoint-origin",
                    name,
                    &expected["admission"],
                    &json!(actual_admission),
                );
            }

            match (
                input.get("fingerprint").and_then(Value::as_str),
                expected.get("identity_input").and_then(Value::as_str),
            ) {
                (Some(fingerprint_hex), Some(identity_input_hex)) => {
                    let fingerprint_bytes = hex::decode(fingerprint_hex).expect("hex fingerprint");
                    let fingerprint: [u8; 32] = fingerprint_bytes
                        .try_into()
                        .expect("32-byte boundary fingerprint");
                    let identity_input =
                        hex::decode(identity_input_hex).expect("hex identity_input");
                    let expected_digest: [u8; 32] = Sha256::digest(&identity_input).into();
                    let actual_digest = endpoint.identity_digest(&fingerprint);
                    if actual_digest != expected_digest {
                        failures.push(format!(
                            "endpoint-origin/{name} (identity_digest):\n  expected: {}\n  actual:   {}",
                            hex::encode(expected_digest),
                            hex::encode(actual_digest),
                        ));
                    }
                }
                (None, None) => {}
                _ => {
                    failures.push(format!(
                        "endpoint-origin/{name}: mismatched presence of fingerprint and identity_input"
                    ));
                }
            }
        }
    }
}

fn replay_endpoint_validate(
    name: &str,
    input: &Value,
    expected: &Value,
    failures: &mut Vec<String>,
) {
    let endpoint = EndpointOrigin::parse(input["endpoint"].as_str().expect("endpoint"))
        .expect("valid endpoint in validate vector");
    let listener = DeliveryScheme::parse(input["listener"].as_str().expect("listener"))
        .expect("valid listener scheme");
    let authority = input["authority"].as_str().expect("authority");

    let tls_identity = if input["tls"].is_null() {
        None
    } else if let Some(sni) = input["tls"].get("sni").and_then(Value::as_str) {
        Some(TlsEndpointIdentity::DnsSni(sni))
    } else if let Some(ip) = input["tls"].get("ip").and_then(Value::as_str) {
        Some(TlsEndpointIdentity::IpSubjectAltName(
            ip.parse::<IpAddr>().expect("valid tls ip"),
        ))
    } else {
        panic!("unexpected tls identity json: {}", input["tls"]);
    };

    let actual = match endpoint.validate_request(listener, authority, tls_identity) {
        Ok(()) => json!({ "valid": true }),
        Err(error) => json!({ "error": endpoint_origin_error_str(&error) }),
    };

    record_comparison(failures, "endpoint-origin", name, expected, &actual);
}

fn endpoint_origin_error_str(error: &EndpointOriginError) -> &'static str {
    match error {
        EndpointOriginError::InvalidUrl { .. } => "invalid_url",
        EndpointOriginError::InvalidAuthority { .. } => "invalid_authority",
        EndpointOriginError::UnsupportedScheme(_) => "unsupported_scheme",
        EndpointOriginError::MissingHost => "missing_host",
        EndpointOriginError::MissingPort => "missing_port",
        EndpointOriginError::InvalidPort => "invalid_port",
        EndpointOriginError::UserInfo => "user_info",
        EndpointOriginError::NonOriginComponents => "non_origin_components",
        EndpointOriginError::TrailingDot => "trailing_dot",
        EndpointOriginError::InvalidDnsName => "invalid_dns_name",
        EndpointOriginError::Ipv6ZoneId => "ipv6_zone_id",
        EndpointOriginError::Ipv4MappedIpv6 => "ipv4_mapped_ipv6",
        EndpointOriginError::OriginMismatch => "origin_mismatch",
        EndpointOriginError::MissingTlsIdentity => "missing_tls_identity",
        EndpointOriginError::UnexpectedTlsIdentity => "unexpected_tls_identity",
        EndpointOriginError::SniMismatch => "sni_mismatch",
        EndpointOriginError::IpSanMismatch => "ip_san_mismatch",
    }
}

// ---------------------------------------------------------------------------
// 12. retention-document.json
// ---------------------------------------------------------------------------

fn replay_retention_document(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "retention-document.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let original = parse_retention_selector_doc(&input["selector"]);
        let mut canonical = original.clone();
        let actual = match canonical.canonicalize() {
            Ok(()) => {
                let canonical_json = canonical
                    .to_canonical_json()
                    .expect("valid canonical retention selector json");
                let validated = validate_canonical_retention_selector_json(&canonical_json)
                    .expect("canonicalized retention selector must pass DB-boundary validation");
                assert_eq!(
                    validated, canonical,
                    "retention-document/{name}: round-tripped canonical selector must match"
                );
                json!({
                    "canonical": canonical == original,
                    "canonical_json": canonical_json,
                    "document": retention_selector_doc_json(&canonical),
                })
            }
            Err(RetentionSelectorError::InvalidRequirement(_)) => {
                json!({ "error": "invalid_requirement" })
            }
            Err(other) => json!({ "error": format!("{other:?}") }),
        };

        record_comparison(failures, "retention-document", name, expected, &actual);
    }

    counts
}

fn parse_retention_selector_doc(value: &Value) -> RetentionSelectorDocument {
    let channel_targets = value.get("channel_targets").and_then(|entry| {
        if entry.is_null() {
            return None;
        }
        let all = entry.get("all").and_then(Value::as_bool).unwrap_or(false);
        let names = entry
            .get("names")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().expect("channel name str").to_string())
                    .collect()
            })
            .unwrap_or_default();
        Some(ChannelTargetDocument { all, names })
    });

    let recent_releases = value.get("recent_releases").and_then(|entry| {
        if entry.is_null() {
            return None;
        }
        let count = u32::try_from(entry["count"].as_u64().expect("recent count"))
            .expect("u32 recent count");
        let include_prereleases = entry
            .get("include_prereleases")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Some(RecentReleasesDocument {
            count,
            include_prereleases,
        })
    });

    let release_tags = value
        .get("release_tags")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| item.as_str().expect("release tag str").to_string())
                .collect()
        })
        .unwrap_or_default();

    let semver = value.get("semver").and_then(|entry| {
        if entry.is_null() {
            return None;
        }
        let include_prereleases = entry
            .get("include_prereleases")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let requirement = entry["requirement"]
            .as_str()
            .expect("semver requirement str")
            .to_string();
        Some(SemverSelectorDocument {
            include_prereleases,
            requirement,
        })
    });

    RetentionSelectorDocument {
        all_releases: value
            .get("all_releases")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        channel_targets,
        current_catalog: value
            .get("current_catalog")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        recent_releases,
        release_tags,
        semver,
    }
}

fn retention_selector_doc_json(doc: &RetentionSelectorDocument) -> Value {
    let channel_targets = doc.channel_targets.as_ref().map(|channels| {
        json!({
            "all": channels.all,
            "names": channels.names,
        })
    });
    let recent_releases = doc.recent_releases.as_ref().map(|recent| {
        json!({
            "count": recent.count,
            "include_prereleases": recent.include_prereleases,
        })
    });
    let semver = doc.semver.as_ref().map(|spec| {
        json!({
            "include_prereleases": spec.include_prereleases,
            "requirement": spec.requirement,
        })
    });

    json!({
        "all_releases": doc.all_releases,
        "channel_targets": channel_targets,
        "current_catalog": doc.current_catalog,
        "recent_releases": recent_releases,
        "release_tags": doc.release_tags,
        "semver": semver,
    })
}

// ---------------------------------------------------------------------------
// 13. iam-mint.json
// ---------------------------------------------------------------------------

fn replay_iam_mint(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "iam-mint.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        counts.replayed += 1;
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        let actual = match parse_iam_context(input) {
            None => json!({ "context": "malformed" }),
            Some(ctx) => {
                let minter = parse_iam_grants(&input["minter"]);
                let owner = parse_iam_grants(&input["owner"]);
                let perms = parse_permissions_vec(&input["perms"]);

                let controls = match input["whom"].as_str().expect("whom") {
                    "self" => allow(&minter, Permission::TokensSelf, &ctx),
                    "serviceAccount" => allow(&minter, Permission::TokensManage, &ctx),
                    "otherUser" => false,
                    other => panic!("unexpected iam-mint whom: {other}"),
                };

                let beyond_minter: Vec<&str> = perms
                    .iter()
                    .copied()
                    .filter(|perm| !allow(&minter, *perm, &ctx))
                    .map(Permission::as_str)
                    .collect();
                let beyond_owner: Vec<&str> = perms
                    .iter()
                    .copied()
                    .filter(|perm| !allow(&owner, *perm, &ctx))
                    .map(Permission::as_str)
                    .collect();

                let may_mint = controls && beyond_minter.is_empty() && beyond_owner.is_empty();
                let owner_only_rule = controls && beyond_owner.is_empty();

                json!({
                    "beyondMinter": beyond_minter,
                    "beyondOwner": beyond_owner,
                    "context": "ok",
                    "controls": controls,
                    "mayMint": may_mint,
                    "ownerOnlyRule": owner_only_rule,
                })
            }
        };

        record_comparison(failures, "iam-mint", name, expected, &actual);
    }

    counts
}

// ---------------------------------------------------------------------------
// 14. target-decode.json
// ---------------------------------------------------------------------------

fn replay_target_decode(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "target-decode.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        // `RouteAdvertisementPath::parse_raw_target` always enforces Unicode
        // NFC normalization; skip the model's negative non-NFC identity
        // normalizer test vector.
        if input.get("normalizer").and_then(Value::as_str) == Some("identity") {
            counts.skipped += 1;
            continue;
        }

        // `aos_hub_model::delivery::classify_capability` models three classes
        // (`Git`, `NixCache`, `Web`); OCI classification lives in
        // `aos-hub-service` (tracked under KER-13).
        if expected.get("class").and_then(Value::as_str) == Some("oci") {
            counts.skipped += 1;
            continue;
        }

        counts.replayed += 1;
        let actual = replay_target_decode_case(input);
        record_comparison(failures, "target-decode", name, expected, &actual);
    }

    counts
}

fn replay_target_decode_case(input: &Value) -> Value {
    let owned_target;
    let raw_target = if let Some(target_hex) = input.get("target_hex").and_then(Value::as_str) {
        let raw_bytes = hex::decode(target_hex).expect("hex target_hex");
        match String::from_utf8(raw_bytes) {
            Ok(valid) => {
                owned_target = valid;
                owned_target.as_str()
            }
            Err(_) => return json!({ "error": "invalid_utf8" }),
        }
    } else {
        input["target"].as_str().expect("target str")
    };

    let request_path = match RouteAdvertisementPath::parse_raw_target(raw_target) {
        Ok(path) => path,
        Err(RoutePathError::EncodedAscii(byte)) => {
            return json!({
                "byte": byte,
                "error": "encoded_ascii",
            });
        }
        Err(error) => return json!({ "error": route_path_error_str(&error) }),
    };

    let mut out = Map::new();
    out.insert(
        "canonical_hex".into(),
        json!(hex::encode(request_path.as_str().as_bytes())),
    );
    out.insert("path".into(), json!(request_path.as_str()));

    let Some(routes_val) = input.get("routes").filter(|val| !val.is_null()) else {
        return Value::Object(out);
    };

    let surface = match input
        .get("surface")
        .and_then(Value::as_str)
        .unwrap_or("registry")
    {
        "registry" => DeliverySurfaceKind::Registry,
        "binary_cache" => DeliverySurfaceKind::BinaryCache,
        other => panic!("unexpected target-decode surface: {other}"),
    };

    let mut candidates = Vec::new();
    for route in routes_val.as_array().expect("routes array") {
        let id = route["id"].as_u64().expect("route id");
        let raw_base = route["base_path"].as_str().expect("base_path");
        match RouteAdvertisementBasePath::parse(raw_base) {
            Ok(base_path) => candidates.push(RouteCandidate {
                base_path,
                route: id,
            }),
            Err(error) => {
                return json!({
                    "error": "invalid_base_path",
                    "reason": route_path_error_str(&error),
                    "route": id,
                });
            }
        }
    }

    match longest_prefix_match(&request_path, &candidates) {
        Err(RouteMatchError::DuplicateBasePath { base_path }) => json!({
            "base_path": base_path,
            "error": "duplicate_base_path",
        }),
        Ok(None) => {
            out.insert("route".into(), Value::Null);
            Value::Object(out)
        }
        Ok(Some(matched)) => {
            let class = match classify_capability(surface, matched.relative_path) {
                DeliveryCapability::Git => "git",
                DeliveryCapability::NixCache => "nix_cache",
                DeliveryCapability::Web => "web",
            };
            out.insert("base_path".into(), json!(matched.base_path.as_str()));
            out.insert("class".into(), json!(class));
            out.insert("relative_path".into(), json!(matched.relative_path));
            out.insert("route".into(), json!(*matched.route));
            Value::Object(out)
        }
    }
}

// ---------------------------------------------------------------------------
// 15. oci-path.json
// ---------------------------------------------------------------------------

fn replay_oci_path(root: &Path, failures: &mut Vec<String>) -> SuiteCounts {
    let vectors = load_vectors(root, "oci-path.json");
    let mut counts = SuiteCounts::default();

    for case in &vectors {
        let name = case["name"].as_str().expect("case name");
        let input = &case["input"];
        let expected = &case["expected"];

        // OCI Distribution path grammar (`parse_oci_path`), route OCI admission,
        // and method-to-action mapping live in `aos-hub-service::oci` rather than
        // `aos-hub-model` (and four-class `Oci` capability classification in
        // `aos-hub-model` is tracked under KER-13).
        if expected.get("class").and_then(Value::as_str) == Some("oci") {
            counts.skipped += 1;
            continue;
        }

        counts.replayed += 1;
        let surface = match input
            .get("surface")
            .and_then(Value::as_str)
            .unwrap_or("registry")
        {
            "registry" => DeliverySurfaceKind::Registry,
            "binary_cache" => DeliverySurfaceKind::BinaryCache,
            other => panic!("unexpected oci-path surface: {other}"),
        };
        let path = input["path"].as_str().expect("oci-path path");
        let class = match classify_capability(surface, path) {
            DeliveryCapability::Git => "git",
            DeliveryCapability::NixCache => "nix_cache",
            DeliveryCapability::Web => "web",
        };
        let actual = json!({ "class": class });
        record_comparison(failures, "oci-path", name, expected, &actual);
    }

    counts
}
