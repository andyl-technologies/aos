//! Adds storage, asking only what the chosen provider needs.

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

/// Providers whose files live in a bucket reached over the network.
const BUCKETS: &[&str] = &["aws", "r2", "s3"];

/// Amazon regions offered while typing. Any other region is accepted too.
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
        // The service gives the Hub itself exactly one binding, of a built-in
        // kind, and gives organizations only buckets.
        let providers = if instance {
            vec![
                Choice::new("local", "A folder on the Hub's server").about(
                    "Simplest for a single server. Not available when the Hub runs on Cloudflare.",
                ),
                Choice::new("deployment", "The Hub's built-in bucket")
                    .about("The R2 bucket attached when the Hub was deployed on Cloudflare."),
            ]
        } else {
            vec![
                Choice::new("aws", "Amazon S3").about("A bucket in your AWS account."),
                Choice::new("r2", "Cloudflare R2").about("A bucket in your Cloudflare account."),
                Choice::new("s3", "Another S3-compatible service")
                    .about("Such as Backblaze B2, Wasabi, DigitalOcean Spaces, or MinIO with a public HTTPS address."),
            ]
        };

        Ok(Form::new("Add storage", cx.page_href("storage"))
            .intro("Connect a place where registries and caches can keep their files. Nothing moves there until you choose it for a registry or cache.")
            .step(
                Step::new("Provider")
                    .field(Field::cards("provider", "Where are the files kept?", providers).required())
                    .field(
                        Field::text("name", "Name")
                            .hint("People choose storage by this name when they set up a registry or cache.")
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
                            "Who can read this bucket directly?",
                            vec![
                                Choice::new("private", "Only the Hub")
                                    .about("The bucket is private, and the Hub uses a credential. You connect it right after this. Required for uploads."),
                                Choice::new("public", "Anyone")
                                    .about("The bucket is already public. The Hub can read from it without a credential, but can't write to it."),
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
                "You already have storage with this name.".to_string(),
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
            return Ok(Review::direct(format!("add the storage {name}.")).blocker(
                "The Hub already has its own storage, and it can have only one. Organizations can add as many of their own as they need.",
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

        let review = Review::planned(response, format!("add the storage {name}."))?
            .change(Change::add("Name", name))
            .change(Change::add("Kept in", super::provider_label(&preview)))
            .change(Change::add("Location", super::location(&estate, &preview)))
            .confirm("Add storage");
        let review = if let Some(endpoint) = object_endpoint(&preview) {
            review.change(Change::add("Service address", endpoint))
        } else {
            review
        };
        Ok(match super::access_mode(&preview) {
            Some("private") => review
                .change(Change::add("Access", "Private, with a credential"))
                .consequence("The Hub can't open the bucket until you connect a credential. That's the next step."),
            Some(_) => review
                .change(Change::add("Access", "Public, read only"))
                .consequence("The Hub can read from this bucket but never write to it."),
            None => review,
        }
        .consequence("You can't change the location later. To use a different place, add it as new storage and move to it."))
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
            .ok_or_else(|| RpcError::Unavailable("the Hub returned no storage binding".into()))?;
        let id = &binding.stable_id;
        let next = detail_href(cx, Kind::Storage, id);
        if !super::needs_credentials(&binding) {
            return Ok(Receipt::done("Storage added", next));
        }

        let connect = cx.action_href_with("binding-credential", &[("id", id), ("purpose", "read")]);
        Ok(Receipt::done("Storage added", next).page(html! {
            (ui::note(Tone::Busy, "One more step", html! {
                p { (values.get("name")) " needs a credential before the Hub can use it. Start with one for reading files." }
            }))
            p { (ui::button("Connect a credential", &connect)) }
        }))
    }
}

/// Asks for a location in each provider's own vocabulary.
fn location_step(instance: bool) -> Step {
    if instance {
        return Step::new("Location").field(
            Field::text("root_path", "Folder on the server")
                .hint(
                    "A full path that the Hub's process can read and write, on a disk you back up.",
                )
                .placeholder("/var/lib/aos-hub/storage")
                .required()
                .when("provider", &["local"]),
        );
    }

    Step::new("Location")
        .field(
            Field::text("bucket", "Bucket name")
                .hint("Create the bucket at your provider first. The Hub doesn't create it for you.")
                .placeholder("acme-releases")
                .required()
                .rule(Rule::MaxLength(255))
                .when("provider", BUCKETS),
        )
        .field(
            Field::combobox("aws_region", "AWS region")
                .hint("Shown next to the bucket's name in the S3 console.")
                .placeholder("eu-central-1")
                .required()
                .when("provider", &["aws"]),
        )
        .field(
            Field::text("r2_account", "Cloudflare account ID")
                .hint("32 letters and numbers. In the Cloudflare dashboard, open R2 and look under Account details.")
                .placeholder("0123456789abcdef0123456789abcdef")
                .required()
                .when("provider", &["r2"]),
        )
        .field(
            Field::select(
                "r2_jurisdiction",
                "Data location guarantee",
                vec![
                    Choice::new("default", "None (most buckets)"),
                    Choice::new("eu", "European Union"),
                    Choice::new("fedramp", "FedRAMP"),
                ],
            )
            .help("Cloudflare calls this the bucket's jurisdiction. You chose it when you created the bucket, and buckets with one use a different address.")
            .value("default")
            .required()
            .when("provider", &["r2"]),
        )
        .field(
            Field::text("s3_endpoint", "Service address")
                .hint("Your provider calls this the S3 endpoint. Don't include the bucket name.")
                .placeholder("https://s3.eu-central-003.backblazeb2.com")
                .help("The Hub connects over the internet, so the address must use HTTPS and can't point to a private network.")
                .required()
                .rule(Rule::HttpsUrl)
                .when("provider", &["s3"]),
        )
        .field(
            Field::text("s3_region", "Region")
                .hint("Copy it from your provider. If it doesn't have regions, us-east-1 usually works.")
                .value("us-east-1")
                .required()
                .when("provider", &["s3"]),
        )
        .field(
            Field::text("prefix", "Folder inside the bucket")
                .hint("Leave blank to use the whole bucket. Choose a folder if the bucket holds other things too.")
                .placeholder("aos")
                .when("provider", BUCKETS),
        )
        .aside(html! {
            p.dim { "The Hub needs only the location here. It never asks for a password or key on this page." }
        })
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

/// Turns the answers into the provider the service stores.
///
/// Answers for other providers are ignored, because switching provider keeps
/// what was typed before.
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
                    "Enter a region code, like eu-central-1.",
                ));
            }
            // Amazon runs its China regions as a separate service.
            let suffix = if region.starts_with("cn-") { ".cn" } else { "" };
            object(format!("https://s3.{region}.amazonaws.com{suffix}"), region).map(Provider::S3)
        }
        "r2" => {
            let account = values.get("r2_account").to_lowercase();
            if account.len() != 32 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ActionError::field(
                    "r2_account",
                    "An account ID has exactly 32 letters and numbers. Copy it again from Cloudflare.",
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
                    "Enter the full path, starting with a slash.",
                ));
            }
            Ok(Provider::LocalFilesystem(
                pb::LocalFilesystemStorageProvider { root_path },
            ))
        }
        "deployment" => Ok(Provider::DeploymentR2(pb::DeploymentR2StorageProvider {
            bucket_binding: aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT.to_string(),
        })),
        _ => Err(ActionError::field("provider", "Choose an option.")),
    }
}

fn bucket(values: &Values) -> Result<String, ActionError> {
    let bucket = values.get("bucket");
    if bucket.contains("://") || bucket.contains(['/', ' ']) {
        return Err(ActionError::field(
            "bucket",
            "Enter only the bucket's name, without an address or a folder.",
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
            "Use folder names separated by single slashes, like aos/releases.",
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
        .ok_or_else(|| problem("Enter a full address that starts with https://."))?;
    if !matches!(url.path(), "" | "/") || url.query().is_some() || !url.username().is_empty() {
        return Err(problem(
            "Enter only the service's address. The bucket and folder have their own fields.",
        ));
    }
    aos_hub_model::url_guard::is_safe_remote_url(url.as_str())
        .map_err(|_| problem("The Hub can only use an address that is public on the internet."))?;

    let host = match url.host() {
        Some(url::Host::Domain(name)) => Host::DnsName(name.to_string()),
        Some(url::Host::Ipv4(address)) => Host::Ipv4(address.octets().to_vec()),
        Some(url::Host::Ipv6(address)) => Host::Ipv6(address.octets().to_vec()),
        None => return Err(problem("The address has no hostname.")),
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
