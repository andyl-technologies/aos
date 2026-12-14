//! Hub release ability-graph and native deployment-report commands.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_core::Sha256Digest;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};
use aos_module_docs::runtime::deployment::{
    NativeDeploymentReport, NativePackageIdentity, NativeReleaseGraph, ReleasedReference,
};

use crate::cli::HubAccessArgs;
use crate::commands::hub::client::hub_client;
use crate::commands::input::read_bounded_file;

pub(super) async fn documentation_abilities(
    printer: &Printer,
    access: &HubAccessArgs,
    registry: &str,
    release: Option<&str>,
    platform: Option<&str>,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    let response: hub_types::GetReleaseAbilityGraphResponse = client
        .call_topology(
            HubTopologyMethod::GetReleaseAbilityGraph,
            &hub_types::GetReleaseAbilityGraphRequest {
                registry: registry.to_owned(),
                release: release.unwrap_or_default().to_owned(),
                platform: platform.unwrap_or_default().to_owned(),
            },
        )
        .await?;
    let graph = verify_ability_graph_response(&response)?;
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted release ability graph identity")?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "identity": {
                "registry_commit": identity.registry_commit,
                "release": identity.release,
                "platform": identity.platform,
                "graph_sha256": identity.graph_sha256,
            },
            "graph": graph,
        }));
    } else {
        print_ability_graph(&graph, identity)?;
    }
    Ok(())
}

pub(super) struct DocumentationReportArgs<'a> {
    pub(super) access: &'a HubAccessArgs,
    pub(super) transaction: &'a Path,
    pub(super) outputs: Option<&'a Path>,
    pub(super) expected_digest: Option<&'a str>,
    pub(super) registry: &'a str,
    pub(super) release: Option<&'a str>,
    pub(super) package: &'a str,
    pub(super) version: &'a str,
    pub(super) platform: &'a str,
    pub(super) deployment: &'a str,
    pub(super) sequence: u64,
    pub(super) reporter_resource_version: u64,
    pub(super) valid_for_seconds: u64,
}

pub(super) async fn documentation_report(
    printer: &Printer,
    args: DocumentationReportArgs<'_>,
) -> Result<()> {
    let bytes = read_bounded_file(
        args.transaction,
        aos_module_docs::runtime::MAX_RUNTIME_DOCUMENT_BYTES as u64,
        "native desired transaction",
    )?;
    if let Some(expected) = args.expected_digest {
        anyhow::ensure!(
            Sha256Digest::of_bytes(&bytes) == Sha256Digest::parse(expected)?,
            "native transaction differs from its independent digest"
        );
    }
    let document = aos_module_docs::runtime::RuntimeDocument::from_json(&bytes)?;
    let graph = document
        .transaction_graph()
        .context("report requires a native desired package transaction")?;
    anyhow::ensure!(
        document.value()["system"] == args.platform,
        "transaction platform differs from reporter selection"
    );

    let client = hub_client(&args.access.hub, args.access.token.as_deref()).await?;
    let reference = fetch_verified_ability_reference(&client, &args).await?;
    let reported_outputs = match args.outputs {
        Some(path) => serde_json::from_slice(&read_bounded_file(
            path,
            aos_module_docs::runtime::MAX_RUNTIME_DOCUMENT_BYTES as u64,
            "reported native outputs",
        )?)?,
        None => Default::default(),
    };
    let report = NativeDeploymentReport {
        schema: "aos.module.deployment-report".into(),
        deployment: args.deployment.to_owned(),
        sequence: args.sequence,
        package: reference.identity.clone(),
        graph: serde_json::to_value(graph.graph())?,
        reported_outputs,
        reported_at_unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock precedes Unix epoch")?
            .as_secs(),
        valid_for_seconds: args.valid_for_seconds,
    };
    report.validate_reference(&reference)?;
    let canonical_json = report.canonical_bytes()?;
    let accepted: hub_types::PackageAbilityDeploymentResponse = client
        .call_topology(
            HubTopologyMethod::ReportPackageAbilityDeployment,
            &hub_types::ReportPackageAbilityDeploymentRequest {
                registry: args.registry.to_owned(),
                deployment: args.deployment.to_owned(),
                reporter_resource_version: args.reporter_resource_version,
                canonical_json: canonical_json.clone(),
            },
        )
        .await?;
    anyhow::ensure!(
        accepted.canonical_json == canonical_json,
        "Hub changed native reporter assertion bytes"
    );
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "report": report,
            "authority": accepted.authority,
            "receivedAt": accepted.received_at,
            "expiresAt": accepted.expires_at,
            "liveStateVerified": false,
        }));
    } else {
        printer.success(&format!(
            "reported deployment overlay for {} (authority={}, expires_at={})",
            args.deployment, accepted.authority, accepted.expires_at
        ));
    }
    Ok(())
}

async fn fetch_verified_ability_reference(
    client: &aos_hub_client::HubClient,
    args: &DocumentationReportArgs<'_>,
) -> Result<ReleasedReference> {
    let response: hub_types::GetPackageAbilityReferenceResponse = client
        .call_topology(
            HubTopologyMethod::GetPackageAbilityReference,
            &hub_types::GetPackageAbilityReferenceRequest {
                registry: args.registry.to_owned(),
                package: args.package.to_owned(),
                version: args.version.to_owned(),
                platform: args.platform.to_owned(),
                release: args.release.unwrap_or_default().to_owned(),
            },
        )
        .await?;
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted native reference identity")?;
    anyhow::ensure!(
        identity.package == args.package
            && identity.version == args.version
            && identity.platform == args.platform
            && args
                .release
                .is_none_or(|release| release == identity.release)
            && !identity.release_snapshot_id.is_empty()
            && Sha256Digest::of_bytes(&response.canonical_json)
                == Sha256Digest::parse(&identity.document_sha256)?
            && response.etag == identity.document_sha256,
        "Hub native reference differs from selected signed identity"
    );
    Ok(ReleasedReference {
        identity: NativePackageIdentity {
            registry_commit: identity.registry_commit.clone(),
            package: identity.package.clone(),
            version: identity.version.clone(),
            platform: identity.platform.clone(),
            document_sha256: Sha256Digest::parse(&identity.document_sha256)?,
        },
        reference_json: String::from_utf8(response.canonical_json)?,
    })
}

pub(super) fn verify_ability_graph_response(
    response: &hub_types::GetReleaseAbilityGraphResponse,
) -> Result<NativeReleaseGraph> {
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted native release reference identity")?;
    let graph = NativeReleaseGraph::decode(&response.canonical_json)?;
    anyhow::ensure!(
        graph.platform == identity.platform
            && graph.registry_commit == identity.registry_commit
            && graph.release == identity.release
            && Sha256Digest::of_bytes(&response.canonical_json)
                == Sha256Digest::parse(&identity.graph_sha256)?
            && response.etag == identity.graph_sha256,
        "Hub native release graph identity differs from its exact bytes"
    );
    Ok(graph)
}

fn print_ability_graph(
    graph: &NativeReleaseGraph,
    identity: &hub_types::ReleaseAbilityGraphIdentity,
) -> Result<()> {
    println!(
        "Native declarations for release {} on {} (commit {})",
        identity.release, graph.platform, identity.registry_commit
    );
    for reference in &graph.references {
        println!(
            "\n{} {}",
            reference.identity.package, reference.identity.version
        );
        let document = reference.check()?;
        print!("{}", document.render_plain());
    }
    Ok(())
}
