//! Installed native references bound to signed directory locators.
//!
//! Coordinates local installed documentation queries, man-page installation,
//! cache management, LSP startup, and delegates Hub queries to [`remote`] and
//! local loopback HTTP browsing to [`serve`].

mod remote;
mod serve;

#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_module_docs::runtime::RuntimeDocument;
use serde_json::json;
use sha2::{Digest, Sha256};

use aos_package_manager::native_deployment::read_regular_bounded;
use aos_package_manager::profile::{Profile, meta, write_atomic_file};
use aos_package_manager::{
    DocumentationCacheCommand, DocumentationCommand, DocumentationOutput, OptionsCommand,
};

pub(crate) use remote::remote_schema;

pub(super) struct InstalledReference {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) registry: String,
    pub(super) registry_commit: Option<String>,
    pub(super) bytes: Vec<u8>,
    pub(super) document: RuntimeDocument,
}

fn decode_file(path: &Path) -> Result<(Vec<u8>, RuntimeDocument)> {
    let bytes = read_regular_bounded(path, aos_module_docs::runtime::MAX_RUNTIME_DOCUMENT_BYTES)?;
    let document = RuntimeDocument::from_json(&bytes)?;
    Ok((bytes, document))
}

fn installed(system: bool) -> Result<Vec<InstalledReference>> {
    let profile = Profile::open_readonly(super::scope(system));
    let mut documents = Vec::new();
    for installed in meta::list_meta(&profile)? {
        let Some(apm) = installed.apm else { continue };
        let Some(artifact) = apm.module_documentation else {
            continue;
        };
        let bytes = aos_deployment::artifact::read_document(&artifact, "options.json")
            .with_context(|| {
                format!(
                    "reading native documentation for {} {}",
                    apm.name, apm.version
                )
            })?;
        let document = RuntimeDocument::from_json(&bytes)?;
        let deployment = apm
            .deployment
            .context("native installed documentation has no retained deployment envelope")?;
        let envelope_bytes =
            aos_deployment::artifact::read_document(&deployment, "deployment.json")?;
        let envelope = aos_deployment_format::model::Envelope::decode(&envelope_bytes)?;
        ensure!(
            envelope.package.name == apm.name
                && envelope.package.version == apm.version
                && envelope.package.path == installed.store_path,
            "installed native deployment differs from its package identity"
        );
        document.verify_package_identity(&apm.name, &apm.version, &envelope.system)?;
        documents.push(InstalledReference {
            name: apm.name,
            version: apm.version,
            registry: apm.registry,
            registry_commit: None,
            bytes,
            document,
        });
    }
    documents.sort_by(|left, right| {
        (&left.name, &left.version, &left.registry).cmp(&(
            &right.name,
            &right.version,
            &right.registry,
        ))
    });
    Ok(documents)
}

pub(super) async fn installed_async(system: bool) -> Result<Vec<InstalledReference>> {
    tokio::task::spawn_blocking(move || installed(system))
        .await
        .context("loading installed native documentation task panicked")?
}

fn select<'a>(
    documents: &'a [InstalledReference],
    name: &str,
    version: Option<&str>,
    platform: Option<&str>,
) -> Result<&'a InstalledReference> {
    let mut candidates = documents.iter().filter(|document| {
        document.name == name
            && version.is_none_or(|version| version == document.version)
            && platform.is_none_or(|platform| {
                document
                    .document
                    .reference()
                    .is_some_and(|reference| reference.system == platform)
            })
    });
    let selected = candidates
        .next()
        .with_context(|| format!("no native installed documentation matches '{name}'"))?;
    ensure!(
        candidates.next().is_none(),
        "installed documentation selection for '{name}' is ambiguous"
    );
    Ok(selected)
}

fn roff(document: &RuntimeDocument) -> Vec<u8> {
    let mut output = String::from(".TH AOS-PACKAGE 5\n.SH REFERENCE\n");
    for line in document.render_plain().lines() {
        output.push_str("\\&");
        output.push_str(&line.replace('\\', "\\e"));
        output.push('\n');
    }
    output.into_bytes()
}

/// Handles installed reference commands without consulting retired provider projections.
///
/// # Errors
/// Returns an error for damaged signed artifacts, absent exact selections,
/// invalid listeners, editor framing failures, or output failures.
pub(crate) async fn run(command: &DocumentationCommand, printer: &Printer) -> Option<Result<()>> {
    Some(match command {
        DocumentationCommand::Show {
            package,
            version,
            platform,
            format,
            output,
            hub,
            registry,
            token,
            system,
        } => {
            run_show(
                ShowRequest {
                    package,
                    version: version.as_deref(),
                    platform: platform.as_deref(),
                    format: *format,
                    output: output.as_deref(),
                    hub: hub.as_deref(),
                    registry: registry.as_deref(),
                    token: token.as_deref(),
                    system: *system,
                },
                printer,
            )
            .await
        }
        DocumentationCommand::Search {
            query,
            kind,
            limit,
            hub,
            registry,
            token,
            system,
        } => match hub {
            Some(hub) => {
                remote::remote_search(
                    hub,
                    registry.as_deref(),
                    token.as_deref(),
                    query,
                    kind.as_deref(),
                    *limit,
                    printer,
                )
                .await
            }
            None => search(*system, query, kind.as_deref(), *limit, printer).await,
        },
        DocumentationCommand::Lsp { system, documents } => run_lsp(*system, documents).await,
        DocumentationCommand::Man {
            package,
            install,
            print_path,
            system,
        } => run_man(package, *install, *print_path, *system, printer).await,
        DocumentationCommand::Serve {
            listen,
            once,
            system,
        } => serve::serve(*system, listen, *once, printer).await,
        DocumentationCommand::Cache { command } => cache(command, printer).await,
        DocumentationCommand::Schema {
            hub: None,
            token: None,
        } => (|| {
            super::write_bytes(
                &aos_module_docs::runtime::module_documentation_json_schema()?,
                None,
            )
        })(),
        DocumentationCommand::Schema { .. } => Err(anyhow::anyhow!(
            "native documentation schema is generated locally; use apm schema <package> for an exact signed package reference"
        )),
    })
}

struct ShowRequest<'a> {
    package: &'a str,
    version: Option<&'a str>,
    platform: Option<&'a str>,
    format: Option<DocumentationOutput>,
    output: Option<&'a Path>,
    hub: Option<&'a str>,
    registry: Option<&'a str>,
    token: Option<&'a str>,
    system: bool,
}

async fn run_show(request: ShowRequest<'_>, printer: &Printer) -> Result<()> {
    let documents = match request.hub {
        Some(hub) => vec![
            remote::remote(
                hub,
                request
                    .registry
                    .context("remote documentation requires --registry")?,
                request.token,
                request.package,
                request.version,
                request.platform,
            )
            .await?,
        ],
        None => installed_async(request.system).await?,
    };
    let document = select(
        &documents,
        request.package,
        request.version,
        request.platform,
    )?;
    let format = request
        .format
        .unwrap_or(if printer.mode() == OutputMode::Json {
            DocumentationOutput::Json
        } else {
            DocumentationOutput::Plain
        });
    let bytes = match format {
        DocumentationOutput::Json => document.bytes.clone(),
        DocumentationOutput::Plain => document.document.render_plain().into_bytes(),
        DocumentationOutput::Html => document.document.render_html().into_bytes(),
        DocumentationOutput::Man => roff(&document.document),
    };
    super::write_bytes(&bytes, request.output)
}

async fn run_lsp(system: bool, documents: &[PathBuf]) -> Result<()> {
    let paths = documents.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut loaded = installed(system)?
            .into_iter()
            .map(|loaded| loaded.document)
            .collect::<Vec<_>>();
        for path in &paths {
            loaded.push(decode_file(path)?.1);
        }
        crate::documentation_lsp::run_native(loaded)
    })
    .await
    .context("running native documentation LSP task panicked")?
}

async fn run_man(
    package: &str,
    install: bool,
    print_path: bool,
    system: bool,
    printer: &Printer,
) -> Result<()> {
    let documents = installed_async(system).await?;
    let document = select(&documents, package, None, None)?;
    let bytes = roff(&document.document);
    if !install {
        return super::write_bytes(&bytes, None);
    }

    let digest = hex::encode(Sha256::digest(&document.bytes));
    let path = tokio::task::spawn_blocking(move || -> Result<PathBuf> {
        let directory = Profile::open_readonly(super::scope(system))
            .path
            .join("documentation-cache/native-man");
        fs::create_dir_all(&directory)?;
        let path = directory.join(format!("{digest}.5"));
        write_atomic_file(&path, &bytes, 0o644)?;
        Ok(path)
    })
    .await
    .context("installing native manpage task panicked")??;

    if print_path {
        println!("{}", path.display());
    } else {
        printer.success(&format!("Installed {}", path.display()));
    }
    Ok(())
}

async fn search(
    system: bool,
    query: &str,
    kind: Option<&str>,
    limit: usize,
    printer: &Printer,
) -> Result<()> {
    ensure!(
        (1..=1000).contains(&limit),
        "documentation search --limit must be between 1 and 1000"
    );
    ensure!(
        kind.is_none_or(|kind| matches!(kind, "package" | "option" | "operation")),
        "native documentation kind must be package, option, or operation"
    );
    let mut rows = Vec::new();
    let terms = aos_module_docs::tokenize(query);
    for document in installed_async(system).await? {
        for row in document.document.search_documents() {
            if kind.is_some_and(|kind| row.kind != kind)
                || !terms.iter().all(|term| row.terms.contains_key(term))
            {
                continue;
            }
            rows.push(json!({
                "package": document.name,
                "version": document.version,
                "registry": document.registry,
                "platform": document.document.reference().map(|reference| &reference.system),
                "kind": row.kind,
                "key": row.key,
                "title": row.title,
                "summary": row.summary,
            }));
        }
    }
    rows.truncate(limit);
    if printer.mode() == OutputMode::Json {
        printer.json(&json!(rows));
    } else {
        for row in rows {
            println!(
                "{}\t{}\t{}",
                row["package"].as_str().unwrap_or_default(),
                row["key"].as_str().unwrap_or_default(),
                row["summary"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}

/// Handles local option commands from native module declarations.
///
/// # Errors
/// Returns an error for damaged artifacts, invalid search limits, or absent options.
pub(crate) async fn run_options(command: &OptionsCommand, printer: &Printer) -> Option<Result<()>> {
    Some(match command {
        OptionsCommand::Search {
            query,
            limit,
            hub,
            registry,
            token,
            system,
        } => match hub {
            Some(hub) => {
                remote::remote_search(
                    hub,
                    registry.as_deref(),
                    token.as_deref(),
                    query,
                    Some("option"),
                    *limit,
                    printer,
                )
                .await
            }
            None => search(*system, query, Some("option"), *limit, printer).await,
        },
        OptionsCommand::Complete { prefix, system } => run_options_complete(prefix, *system).await,
        OptionsCommand::Show {
            path,
            package,
            hub,
            registry,
            token,
            system,
        } => {
            run_options_show(
                path,
                package.as_deref(),
                hub.as_deref(),
                registry.as_deref(),
                token.as_deref(),
                *system,
                printer,
            )
            .await
        }
        OptionsCommand::Compare {
            package,
            from,
            to,
            platform,
            hub,
            registry,
            token,
        } => {
            run_options_compare(
                CompareRequest {
                    package,
                    from,
                    to,
                    platform,
                    hub,
                    registry,
                    token: token.as_deref(),
                },
                printer,
            )
            .await
        }
    })
}

async fn run_options_complete(prefix: &str, system: bool) -> Result<()> {
    let documents = installed_async(system).await?;
    let mut paths = documents
        .iter()
        .flat_map(|document| {
            document
                .document
                .options()
                .iter()
                .map(|option| option.path.join("."))
        })
        .filter(|path| path.starts_with(prefix))
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    for path in paths {
        println!("{path}");
    }
    Ok(())
}

async fn run_options_show(
    path: &str,
    package: Option<&str>,
    hub: Option<&str>,
    registry: Option<&str>,
    token: Option<&str>,
    system: bool,
    printer: &Printer,
) -> Result<()> {
    let documents = match hub {
        Some(hub) => {
            let registry = registry.context("remote option lookup requires --registry")?;
            let rows =
                super::remote_search(hub, registry, token, path, Some("option"), 1000).await?;
            let mut documents = Vec::new();
            for row in rows
                .into_iter()
                .filter(|row| row.key == path && package.is_none_or(|pkg| row.package == pkg))
            {
                let document = remote::remote_at_release(
                    hub,
                    registry,
                    token,
                    &row.package,
                    Some(&row.version),
                    Some(&row.platform),
                    Some(&row.release),
                )
                .await?;
                ensure!(
                    document.registry_commit.as_deref() == Some(row.registry_commit.as_str())
                        && hex::encode(Sha256::digest(&document.bytes))
                            == aos_registry_format::store::canonical_digest_hex(
                                &row.document_sha256,
                            )?,
                    "native search result differs from selected reference"
                );
                documents.push(document);
            }
            documents
        }
        None => installed_async(system).await?,
    };

    let mut matches = Vec::new();
    for document in documents
        .iter()
        .filter(|document| package.is_none_or(|pkg| document.name == pkg))
    {
        for option in document
            .document
            .options()
            .iter()
            .filter(|option| option.path.join(".") == path)
        {
            matches.push(json!({
                "package": document.name,
                "version": document.version,
                "registry": document.registry,
                "option": option,
            }));
        }
    }
    ensure!(!matches.is_empty(), "no native option matches '{path}'");
    if printer.mode() == OutputMode::Json {
        printer.json(&json!(matches));
    } else {
        for item in matches {
            println!(
                "{}: {}",
                path,
                item["option"]["description"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}

struct CompareRequest<'a> {
    package: &'a str,
    from: &'a str,
    to: &'a str,
    platform: &'a str,
    hub: &'a str,
    registry: &'a str,
    token: Option<&'a str>,
}

async fn run_options_compare(request: CompareRequest<'_>, printer: &Printer) -> Result<()> {
    let from_document = remote::remote(
        request.hub,
        request.registry,
        request.token,
        request.package,
        Some(request.from),
        Some(request.platform),
    )
    .await?;
    let to_document = remote::remote(
        request.hub,
        request.registry,
        request.token,
        request.package,
        Some(request.to),
        Some(request.platform),
    )
    .await?;
    let comparison = from_document.document.compare(&to_document.document)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::to_value(&comparison)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&comparison)?);
    }
    Ok(())
}

/// Emits the exact installed native reference document.
///
/// # Errors
/// Returns an error for invalid artifacts, ambiguous coordinates, or output failures.
pub(crate) fn schema(
    package: &str,
    version: Option<&str>,
    platform: Option<&str>,
    system: bool,
) -> Result<()> {
    let documents = installed(system)?;
    super::write_bytes(&select(&documents, package, version, platform)?.bytes, None)
}

async fn cache(command: &DocumentationCacheCommand, printer: &Printer) -> Result<()> {
    let (system, collect) = match command {
        DocumentationCacheCommand::Status { system } => (*system, false),
        DocumentationCacheCommand::Gc { system } => (*system, true),
    };
    let (retained_documents, generated_count) =
        tokio::task::spawn_blocking(move || -> Result<(usize, usize)> {
            let documents = installed(system)?;
            let directory = Profile::open_readonly(super::scope(system))
                .path
                .join("documentation-cache/native-man");
            let mut generated = Vec::new();
            match fs::read_dir(&directory) {
                Ok(entries) => {
                    for entry in entries {
                        let entry = entry?;
                        if entry.file_type()?.is_file()
                            && entry
                                .path()
                                .extension()
                                .is_some_and(|extension| extension == "5")
                        {
                            generated.push(entry.path());
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            if collect {
                for path in &generated {
                    fs::remove_file(path)?;
                }
            }
            Ok((documents.len(), generated.len()))
        })
        .await
        .context("inspecting documentation cache task panicked")??;

    let remaining = if collect { 0 } else { generated_count };
    let removed = if collect { generated_count } else { 0 };
    if printer.mode() == OutputMode::Json {
        printer.json(&json!({
            "retained_documents": retained_documents,
            "generated_manpages": remaining,
            "removed": removed,
        }));
    } else {
        println!(
            "{retained_documents} native documents; {remaining} generated manpages; {removed} removed"
        );
    }
    Ok(())
}
