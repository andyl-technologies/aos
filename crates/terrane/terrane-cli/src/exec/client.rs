//! `terrane-sdk` client construction, credential loading, error mapping, and
//! parser-to-SDK value conversions shared across all non-admin CLI commands.

use std::path::PathBuf;

use terrane_core::algebra::MergePolicy as CoreMergePolicy;
use terrane_jobs::runner::JobCredentials;
use terrane_sdk::{
    Client, ClientBuilder, CommitId, Credentials, Domain, EntryPath, ErrorKind, MergePolicy,
    PackId, ReadOnlyClient, RefName, Rev as SdkRev, Selector, SigningKey, TreeView, TrustPolicy,
    WriteCapability, WriterId,
};

use super::CliError;
use crate::parser::{Failure, Invocation, Rev as ParserRev, View as ParserView};

/// Optional per-invocation execution overrides (such as an isolated gateway
/// pack cache directory for concurrent tests).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOptions {
    /// Explicit local directory for caching verified gateway packs and indexes,
    /// overriding `TERRANE_PACK_CACHE_DIR` / `TERRANE_PACK_CACHE`.
    pub gateway_pack_cache_dir: Option<PathBuf>,
    /// Additional known gateway [`PackId`]s consulted before remote discovery,
    /// overriding `TERRANE_GATEWAY_PACK_IDS`.
    pub gateway_known_pack_ids: Vec<PackId>,
}

/// Maps a [`terrane_sdk::Error`] into a [`CliError`] with the canonical
/// `Terrane.Cli` exit-status [`Failure`] class.
pub(super) fn map_sdk_error(err: terrane_sdk::Error) -> CliError {
    let failure = match err.kind() {
        ErrorKind::InvalidInput if err.operation() == Some("ingest_directory") => Failure::Refused,
        ErrorKind::InvalidInput | ErrorKind::InvalidConfig => Failure::Usage,
        ErrorKind::Unauthorized
        | ErrorKind::ReadOnly
        | ErrorKind::Recalled
        | ErrorKind::CheckoutRefused
        | ErrorKind::QuotaExceeded
        | ErrorKind::TooLarge => Failure::Refused,
        ErrorKind::Conflict | ErrorKind::UncertainCommit => Failure::Conflict,
        ErrorKind::NotFound => Failure::NotFound,
        ErrorKind::IntegrityViolation | ErrorKind::StaleMetadata => Failure::Corrupt,
        ErrorKind::Unavailable
        | ErrorKind::Timeout
        | ErrorKind::RedirectExhausted
        | ErrorKind::Io
        | ErrorKind::Internal
        | _ => Failure::Unavailable,
    };
    CliError::new(failure, err.to_string())
}

fn is_gateway_url(raw_url: &str) -> bool {
    raw_url.starts_with("https://") || raw_url.starts_with("http://")
}

/// Loaded CLI credentials from `--token <bundle>`, if supplied.
#[derive(Debug, Clone)]
pub(super) struct CliAuth {
    token: Option<Credentials>,
}

impl CliAuth {
    /// Loads optional `--token <bundle>` credentials from `inv`.
    pub(super) fn from_invocation(inv: &Invocation) -> Result<Self, CliError> {
        let Some(path) = inv.flag_value("token") else {
            return Ok(Self { token: None });
        };
        let creds = Credentials::load_bundle_file(path)
            .map_err(|err| CliError::new(Failure::Refused, err.to_string()))?;
        Ok(Self { token: Some(creds) })
    }

    /// Converts these credentials into [`JobCredentials`] for `terrane-jobs`.
    pub(super) fn as_job_credentials(&self) -> Result<JobCredentials, CliError> {
        if let Some(ref creds) = self.token {
            return Ok(JobCredentials::from_sdk_credentials(creds.clone()));
        }
        JobCredentials::load(None, None)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))
    }

    fn credentials_for_read(&self, raw_url: &str) -> Result<Option<Credentials>, CliError> {
        if is_gateway_url(raw_url) {
            let creds = self.token.as_ref().ok_or_else(|| {
                CliError::new(
                    Failure::Usage,
                    "gateway store URL requires --token <bundle>",
                )
            })?;
            Ok(Some(creds.clone()))
        } else {
            Ok(self.token.clone())
        }
    }

    fn credentials_for_write(
        &self,
        raw_url: &str,
        primary_domain: &Domain,
    ) -> Result<(Credentials, WriterId), CliError> {
        if let Some(ref creds) = self.token {
            let writer_id = derive_writer_id(creds)?;
            return Ok((creds.clone(), writer_id));
        }

        if is_gateway_url(raw_url) {
            return Err(CliError::new(
                Failure::Usage,
                "gateway store URL requires --token <bundle>",
            ));
        }

        let writer_id = default_cli_writer_id()?;
        let ephemeral = SigningKey::generate().map_err(map_sdk_error)?;
        let creds = Credentials::self_signed_for_direct(ephemeral, primary_domain, &writer_id)
            .map_err(map_sdk_error)?;
        Ok((creds, writer_id))
    }
}

fn default_cli_writer_id() -> Result<WriterId, CliError> {
    WriterId::parse("cli").map_err(map_sdk_error)
}

fn derive_writer_id(creds: &Credentials) -> Result<WriterId, CliError> {
    if let Some(wid) = creds.writer_id() {
        return Ok(wid);
    }
    if let Ok(wid) = WriterId::parse(creds.subject()) {
        return Ok(wid);
    }
    default_cli_writer_id()
}

fn apply_exec_options(
    mut builder: ClientBuilder,
    selector: Option<Selector>,
    options: &ExecOptions,
) -> ClientBuilder {
    if let Some(ref dir) = options.gateway_pack_cache_dir {
        builder = builder.gateway_pack_cache_dir(dir);
    }
    if !options.gateway_known_pack_ids.is_empty() {
        builder = builder.gateway_known_pack_ids(options.gateway_known_pack_ids.iter().copied());
    }
    if let Some(sel) = selector {
        builder = builder.default_selector(sel);
    }
    builder
}

/// Opens a strict [`ReadOnlyClient`] (zero write probes on direct stores) for
/// read-only CLI commands.
pub(super) async fn open_read_only_client(
    raw_url: &str,
    auth: &CliAuth,
    selector: Option<Selector>,
    options: &ExecOptions,
) -> Result<ReadOnlyClient, CliError> {
    let trust = TrustPolicy::from_env_or_local_dev().map_err(map_sdk_error)?;
    let creds = auth.credentials_for_read(raw_url)?;
    let builder = ClientBuilder::from_store_url_and_env(raw_url, creds, trust, false)
        .map_err(map_sdk_error)?;
    apply_exec_options(builder, selector, options)
        .connect_read_only()
        .await
        .map_err(map_sdk_error)
}

/// Opens a read-write [`Client`] scoped strictly (`OpenMode::CreateOnly` on
/// direct WAL/provenance prefixes) to `writable_domains`, returning both the
/// client and the effective [`Credentials`].
pub(super) async fn open_read_write_client(
    raw_url: &str,
    auth: &CliAuth,
    primary_domain: &Domain,
    writable_domains: &[Domain],
    selector: Option<Selector>,
    options: &ExecOptions,
) -> Result<(Client, Credentials), CliError> {
    let trust = TrustPolicy::from_env_or_local_dev().map_err(map_sdk_error)?;
    let (creds, writer_id) = auth.credentials_for_write(raw_url, primary_domain)?;
    let write_cap =
        WriteCapability::token_bound(creds.clone(), writer_id).map_err(map_sdk_error)?;
    let builder = ClientBuilder::from_store_url_and_env(raw_url, Some(creds.clone()), trust, false)
        .map_err(map_sdk_error)?
        .write_capability(write_cap)
        .writable_domains(writable_domains.iter().cloned());
    let client = apply_exec_options(builder, selector, options)
        .connect()
        .await
        .map_err(map_sdk_error)?;
    Ok((client, creds))
}

/// Converts a parser [`ParserRev`] into a [`terrane_sdk::Rev`].
pub(super) fn convert_rev(rev: &ParserRev) -> Result<SdkRev, CliError> {
    match rev {
        ParserRev::Commit(d) => Ok(SdkRev::Commit(CommitId::from_bytes(*d.as_bytes()))),
        ParserRev::Ref(r) => Ok(SdkRev::Ref(
            RefName::parse(&r.render()).map_err(map_sdk_error)?,
        )),
    }
}

/// Converts a parser [`ParserView`] into a [`terrane_sdk::TreeView`].
pub(super) fn convert_view(view: &ParserView) -> Result<TreeView, CliError> {
    let rev = convert_rev(&view.rev)?;
    let subpath = convert_path_segments(&view.subdir)?;
    Ok(TreeView::new(rev, subpath))
}

/// Converts validated path byte segments into an [`EntryPath`].
pub(super) fn convert_path_segments(segments: &[Vec<u8>]) -> Result<EntryPath, CliError> {
    if segments.is_empty() {
        return Ok(EntryPath::root());
    }
    let mut joined = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            joined.push('/');
        }
        let s = std::str::from_utf8(seg)
            .map_err(|_| CliError::new(Failure::Usage, "tree path segments must be valid UTF-8"))?;
        joined.push_str(s);
    }
    EntryPath::parse(&joined).map_err(map_sdk_error)
}

/// Converts a `terrane-core` [`CoreMergePolicy`] into a [`terrane_sdk::MergePolicy`].
pub(super) const fn convert_merge_policy(policy: CoreMergePolicy) -> MergePolicy {
    match policy {
        CoreMergePolicy::Fail => MergePolicy::Fail,
        CoreMergePolicy::Ours => MergePolicy::Ours,
        CoreMergePolicy::Theirs => MergePolicy::Theirs,
    }
}
