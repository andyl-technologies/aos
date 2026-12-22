//! Adds a storage binding.

use aos_hub_api as pb;
use maud::html;

use super::super::common::{check_id, id_field};
use super::super::estate::{Estate, Kind, binding_name, detail_href, new_id};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const BUCKETS: &[&str] = &["aws", "r2", "s3"];

const AWS_REGIONS: &[(&str, &str)] = &[
    ("us-east-1", "N. Virginia"),
    ("us-east-2", "Ohio"),
    ("us-west-1", "N. California"),
    ("us-west-2", "Oregon"),
    ("ca-central-1", "Central Canada"),
    ("sa-east-1", "São Paulo"),
    ("eu-west-1", "Ireland"),
    ("eu-west-2", "London"),
    ("eu-west-3", "Paris"),
    ("eu-central-1", "Frankfurt"),
    ("eu-north-1", "Stockholm"),
    ("eu-south-1", "Milan"),
    ("me-south-1", "Bahrain"),
    ("af-south-1", "Cape Town"),
    ("ap-south-1", "Mumbai"),
    ("ap-southeast-1", "Singapore"),
    ("ap-southeast-2", "Sydney"),
    ("ap-northeast-1", "Tokyo"),
    ("ap-northeast-2", "Seoul"),
    ("ap-east-1", "Hong Kong"),
];

/// Adds a storage binding.
pub(in super::super) struct AddStorage;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddStorage {
    fn meta(&self) -> Meta {
        Meta {
            key: "binding-create",
            permission: "binding.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let instance = cx.org_slug().is_err();
        let providers = if instance {
            vec![
                Choice::new("local", "Local filesystem")
                    .about("Host directory; unavailable on Cloudflare deployments."),
                Choice::new("deployment", "Built-in R2")
                    .about("R2 bucket bound to the Cloudflare deployment."),
            ]
        } else {
            vec![
                Choice::new("aws", "Amazon S3"),
                Choice::new("r2", "Cloudflare R2"),
                Choice::new("s3", "S3-compatible").about("Public HTTPS S3 API endpoint."),
            ]
        };

        Ok(Form::new("Add storage", cx.page_href("storage"))
            .step(
                Step::new("Provider")
                    .field(Field::cards("provider", "Provider", providers).required())
                    .field(
                        Field::text("name", "Name")
                            .placeholder("release-artifacts")
                            .required()
                            .rule(Rule::MaxLength(100)),
                    ),
            )
            .step(location_step(instance))
            .step(
                Step::new("Access")
                    .field(
                        Field::cards(
                            "access",
                            "Bucket access",
                            vec![
                                Choice::new("private", "Private")
                                    .about("Uses secret-store credentials. Required for writes."),
                                Choice::new("public", "Public")
                                    .about("Read-only without credentials."),
                            ],
                        )
                        .value("private")
                        .required()
                        .when("provider", BUCKETS),
                    )
                    .field(id_field(Kind::Storage)),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        check_id(values, &mut errors);
        if let Err(ActionError::Field(field, problem)) = provider(values) {
            errors.insert(field.to_string(), problem);
        }

        let name = values.get("name");
        let estate = Estate::load(cx, &[Kind::Storage]).await?;
        let taken = estate
            .bindings
            .iter()
            .any(|binding| estate.owns(&binding.owner_scope_key) && binding_name(binding) == name);
        if taken {
            errors.insert(
                "name".to_string(),
                "Storage binding name already exists.".to_string(),
            );
        }
        Ok(errors)
    }

    async fn suggest(
        &self,
        _cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "aws_region" {
            return Ok(Vec::new());
        }
        let query = query.to_lowercase();
        Ok(AWS_REGIONS
            .iter()
            .filter(|(code, place)| code.contains(&query) || place.to_lowercase().contains(&query))
            .take(10)
            .map(|(code, place)| Suggestion {
                value: (*code).to_string(),
                label: (*code).to_string(),
                about: (*place).to_string(),
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("name");
        let provider = provider(values)?;
        let estate = Estate::load(cx, &[Kind::Storage]).await?;
        if super::is_complete(&estate) {
            return Ok(Review::direct(format!("add storage {name}.")).blocker(
                "Instance already has its single built-in storage binding. Add buckets per organization.",
            ));
        }

        let preview = pb::Binding {
            owner_scope_key: estate.scope.clone(),
            spec: Some(pb::BindingSpec {
                name: name.to_string(),
                provider: Some(provider),
            }),
            ..Default::default()
        };
        let response = cx
            .svc
            .plan_create_binding(
                cx.auth(),
                pb::PlanBindingMutationRequest {
                    stable_id: new_id(Kind::Storage, name, values.optional("permanent_id"), key),
                    owner_scope_key: estate.scope.clone(),
                    spec: preview.spec.clone(),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                    update_mask: Vec::new(),
                },
            )
            .await?;

        let review = Review::planned(response, format!("add storage binding {name}."))?
            .change(Change::add("Name", name))
            .change(Change::add("Provider", super::provider_label(&preview)))
            .change(Change::add("Location", super::location(&estate, &preview)))
            .confirm("Add storage");
        let review = if let Some(endpoint) = object_endpoint(&preview) {
            review.change(Change::add("Endpoint", endpoint))
        } else {
            review
        };
        Ok(match super::access_mode(&preview) {
            Some("private") => review
                .change(Change::add("Access", "Private"))
                .consequence("Connect and validate credentials before use."),
            Some(_) => review
                .change(Change::add("Access", "Public (read-only)"))
                .consequence("Read-only; cannot accept uploads."),
            None => review,
        }
        .consequence("Location is immutable after creation."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let binding = cx
            .svc
            .apply_create_binding(cx.auth(), confirm!(confirmed, ApplyBindingMutationRequest))
            .await?
            .binding
            .ok_or_else(|| RpcError::Unavailable("empty storage binding response".into()))?;
        let id = &binding.stable_id;
        let next = detail_href(cx, Kind::Storage, id);
        if !super::needs_credentials(&binding) {
            return Ok(Receipt::done("Storage added.", next));
        }

        let connect = cx.action_href_with("binding-credential", &[("id", id), ("purpose", "read")]);
        Ok(Receipt::done("Storage added", next).page(html! {
            (ui::note(Tone::Busy, "Connect credentials", html! {
                p { (values.get("name")) " requires credentials before use." }
            }))
            p { (ui::button("Connect credential", &connect)) }
        }))
    }
}

fn location_step(instance: bool) -> Step {
    if instance {
        return Step::new("Location").field(
            Field::text("root_path", "Directory path")
                .hint("Absolute path readable and writable by Hub.")
                .placeholder("/var/lib/aos-hub/storage")
                .required()
                .when("provider", &["local"]),
        );
    }

    Step::new("Location")
        .field(
            Field::text("bucket", "Bucket")
                .hint("Bucket must already exist at your provider.")
                .placeholder("acme-releases")
                .required()
                .rule(Rule::MaxLength(255))
                .when("provider", BUCKETS),
        )
        .field(
            Field::combobox("aws_region", "AWS region")
                .placeholder("eu-central-1")
                .required()
                .when("provider", &["aws"]),
        )
        .field(
            Field::text("r2_account", "Account ID")
                .hint("32-character Cloudflare account ID.")
                .placeholder("0123456789abcdef0123456789abcdef")
                .required()
                .when("provider", &["r2"]),
        )
        .field(
            Field::select(
                "r2_jurisdiction",
                "Jurisdiction",
                vec![
                    Choice::new("default", "Default"),
                    Choice::new("eu", "EU"),
                    Choice::new("fedramp", "FedRAMP"),
                ],
            )
            .help("Cloudflare R2 bucket jurisdiction set at creation; changes the R2 endpoint hostname.")
            .value("default")
            .required()
            .when("provider", &["r2"]),
        )
        .field(
            Field::text("s3_endpoint", "S3 endpoint")
                .hint("Publicly reachable HTTPS S3 endpoint only (omit bucket name).")
                .placeholder("https://s3.eu-central-003.backblazeb2.com")
                .required()
                .rule(Rule::HttpsUrl)
                .when("provider", &["s3"]),
        )
        .field(
            Field::text("s3_region", "Signing region")
                .hint("Use us-east-1 if provider has no regions.")
                .value("us-east-1")
                .required()
                .when("provider", &["s3"]),
        )
        .field(
            Field::text("prefix", "Prefix")
                .hint("Blank uses bucket root.")
                .placeholder("aos")
                .when("provider", BUCKETS),
        )
}

fn object_endpoint(binding: &pb::Binding) -> Option<String> {
    use pb::binding_spec::Provider;

    let endpoint = match binding.spec.as_ref()?.provider.as_ref()? {
        Provider::S3(provider) => provider.endpoint.as_ref(),
        Provider::R2(provider) => provider.endpoint.as_ref(),
        Provider::LocalFilesystem(_) | Provider::DeploymentR2(_) => None,
    }?;
    Some(super::super::estate::origin(
        &endpoint.scheme,
        &super::endpoint_host(endpoint),
        endpoint.port,
    ))
}

fn provider(values: &Values) -> Result<pb::binding_spec::Provider, ActionError> {
    use pb::binding_spec::Provider;

    let object = |endpoint: String, region: String| -> Result<_, ActionError> {
        Ok(pb::S3StorageProvider {
            bucket: bucket(values)?,
            prefix: prefix(values)?,
            endpoint: Some(parse_endpoint(&endpoint)?),
            signing_region: region,
            access_mode: values.get("access").to_string(),
        })
    };
    match values.get("provider") {
        "aws" => {
            let region = values.get("aws_region").to_lowercase();
            let valid = region
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
            if region.is_empty() || !valid {
                return Err(ActionError::field(
                    "aws_region",
                    "Invalid AWS region code (e.g. eu-central-1).",
                ));
            }
            let suffix = if region.starts_with("cn-") { ".cn" } else { "" };
            object(format!("https://s3.{region}.amazonaws.com{suffix}"), region).map(Provider::S3)
        }
        "r2" => {
            let account = values.get("r2_account").to_lowercase();
            if account.len() != 32 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ActionError::field(
                    "r2_account",
                    "Expected 32 hexadecimal characters.",
                ));
            }
            let jurisdiction = match values.get("r2_jurisdiction") {
                "eu" => ".eu",
                "fedramp" => ".fedramp",
                _ => "",
            };
            let spec = object(
                format!("https://{account}{jurisdiction}.r2.cloudflarestorage.com"),
                "auto".to_string(),
            )?;
            Ok(Provider::R2(pb::R2StorageProvider {
                bucket: spec.bucket,
                prefix: spec.prefix,
                endpoint: spec.endpoint,
                signing_region: spec.signing_region,
                access_mode: spec.access_mode,
            }))
        }
        "s3" => object(
            values.get("s3_endpoint").to_string(),
            values.get("s3_region").to_string(),
        )
        .map(Provider::S3),
        "local" => {
            let root_path = values.get("root_path").to_string();
            if !root_path.starts_with('/') {
                return Err(ActionError::field(
                    "root_path",
                    "Path must be absolute (start with /).",
                ));
            }
            Ok(Provider::LocalFilesystem(
                pb::LocalFilesystemStorageProvider { root_path },
            ))
        }
        "deployment" => Ok(Provider::DeploymentR2(pb::DeploymentR2StorageProvider {
            bucket_binding: aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT.to_string(),
        })),
        _ => Err(ActionError::field("provider", "Select a provider.")),
    }
}

fn bucket(values: &Values) -> Result<String, ActionError> {
    let bucket = values.get("bucket");
    if bucket.contains("://") || bucket.contains(['/', ' ']) {
        return Err(ActionError::field(
            "bucket",
            "Enter bucket name only (no URL or slashes).",
        ));
    }
    Ok(bucket.to_string())
}

fn prefix(values: &Values) -> Result<String, ActionError> {
    let prefix = values.get("prefix").trim_matches('/');
    let odd = |segment: &str| segment.is_empty() || matches!(segment, "." | "..");
    if !prefix.is_empty() && prefix.split('/').any(odd) {
        return Err(ActionError::field(
            "prefix",
            "Use single-slash segments without dot segments (e.g. aos/releases).",
        ));
    }
    Ok(prefix.to_string())
}

fn parse_endpoint(address: &str) -> Result<pb::StorageEndpoint, ActionError> {
    use pb::storage_endpoint::Host;

    let problem = |message: &str| ActionError::field("s3_endpoint", message);
    let url = url::Url::parse(address)
        .ok()
        .filter(|url| url.scheme() == "https")
        .ok_or_else(|| problem("Must be an https:// URL."))?;
    if !matches!(url.path(), "" | "/") || url.query().is_some() || !url.username().is_empty() {
        return Err(problem(
            "Enter endpoint origin only (omit bucket name, path, query, and credentials).",
        ));
    }
    aos_hub_model::url_guard::is_safe_remote_url(url.as_str())
        .map_err(|_| problem("Endpoint must be publicly reachable on the internet."))?;

    let host = match url.host() {
        Some(url::Host::Domain(name)) => Host::DnsName(name.to_string()),
        Some(url::Host::Ipv4(address)) => Host::Ipv4(address.octets().to_vec()),
        Some(url::Host::Ipv6(address)) => Host::Ipv6(address.octets().to_vec()),
        None => return Err(problem("URL is missing a hostname.")),
    };
    Ok(pb::StorageEndpoint {
        scheme: "https".to_string(),
        host: Some(host),
        port: u32::from(url.port_or_known_default().unwrap_or(443)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field_problem(body: &str) -> &'static str {
        match provider(&Values::from_body(body.as_bytes())) {
            Err(ActionError::Field(field, _)) => field,
            other => panic!("expected a field problem, got {other:?}"),
        }
    }

    #[test]
    fn each_provider_derives_its_address_from_what_people_know() {
        let address = |body: &str| {
            let provider = provider(&Values::from_body(body.as_bytes())).unwrap();
            object_endpoint(&pb::Binding {
                spec: Some(pb::BindingSpec {
                    name: "x".into(),
                    provider: Some(provider),
                }),
                ..Default::default()
            })
            .unwrap()
        };
        assert_eq!(
            address("provider=aws&bucket=b&aws_region=EU-central-1&access=private"),
            "https://s3.eu-central-1.amazonaws.com"
        );
        assert_eq!(
            address("provider=aws&bucket=b&aws_region=cn-north-1&access=private"),
            "https://s3.cn-north-1.amazonaws.com.cn"
        );
        assert_eq!(
            address(
                "provider=r2&bucket=b&r2_account=0123456789abcdef0123456789abcdef&r2_jurisdiction=eu&access=private"
            ),
            "https://0123456789abcdef0123456789abcdef.eu.r2.cloudflarestorage.com"
        );
        assert_eq!(
            address(
                "provider=s3&bucket=b&s3_endpoint=https://s3.example.com:9000/&s3_region=x&access=public"
            ),
            "https://s3.example.com:9000"
        );
    }

    #[test]
    fn mistakes_point_at_the_field_to_fix() {
        assert_eq!(field_problem(""), "provider");
        assert_eq!(
            field_problem("provider=r2&bucket=b&r2_account=acme"),
            "r2_account"
        );
        assert_eq!(
            field_problem("provider=aws&aws_region=us-east-1&bucket=s3://b"),
            "bucket"
        );
        assert_eq!(
            field_problem("provider=aws&aws_region=us-east-1&bucket=b&prefix=a/../b"),
            "prefix"
        );
        for address in [
            "http://s3.example.com",
            "https://s3.example.com/bucket",
            "https://127.0.0.1",
        ] {
            assert_eq!(
                field_problem(&format!("provider=s3&bucket=b&s3_endpoint={address}")),
                "s3_endpoint"
            );
        }
        assert_eq!(field_problem("provider=local&root_path=data"), "root_path");
    }
}
