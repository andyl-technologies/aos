//! Read-only observation of claimed filesystem entries and storage views.

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use aos_activation::activation::{Action, Invocation as NativeInvocation};
use aos_activation::provider::Observation;
use aos_core::Sha256Digest;
use serde::Deserialize;
use serde_json::json;

use crate::handler::{inspect_regular_file_nofollow, parse_mode, resolve_storage_view_path};

use super::NativeFilesystem;
use super::claims::{Claim, Input};

impl NativeFilesystem {
    pub(super) fn observe(
        &self,
        invocation: &NativeInvocation,
        input: &Input,
        claim: Option<&Claim>,
    ) -> Result<serde_json::Value> {
        let observation = self.observe_state(invocation, input, claim)?;
        Ok(observation.into_wire_json())
    }

    fn observe_state(
        &self,
        invocation: &NativeInvocation,
        input: &Input,
        claim: Option<&Claim>,
    ) -> Result<Observation> {
        let metadata = match fs::symlink_metadata(&input.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(claim) = claim {
                    let quarantine = input.path.with_file_name(format!(
                        ".aos-native-release-{}",
                        Sha256Digest::of_bytes(claim.id.as_bytes()).hex()
                    ));
                    if let Ok(metadata) = fs::symlink_metadata(&quarantine) {
                        return Ok(if self.ensure_entry_kind(&metadata, claim).is_ok() {
                            Observation::RetrySafe
                        } else {
                            Observation::Indeterminate
                        });
                    }
                }
                return Ok(if invocation.action == Action::Remove && claim.is_none() {
                    Observation::Absent
                } else {
                    Observation::RetrySafe
                });
            }
            Err(error) => return Err(error.into()),
        };

        let Some(claim) = claim else {
            return Ok(Observation::Indeterminate);
        };
        if claim.id != invocation.id
            || claim.path != input.path
            || self.ensure_entry_kind(&metadata, claim).is_err()
        {
            return Ok(Observation::Indeterminate);
        }

        if let Some(previous_path) = &claim.previous_path
            && previous_path != &claim.path
            && let Ok(previous_meta) = fs::symlink_metadata(previous_path)
        {
            let previous_claim = Claim {
                path: previous_path.clone(),
                kind: claim
                    .previous_kind
                    .clone()
                    .unwrap_or_else(|| claim.kind.clone()),
                ..claim.clone()
            };
            if self
                .ensure_entry_kind(&previous_meta, &previous_claim)
                .is_err()
            {
                return Ok(Observation::Indeterminate);
            }
        }

        if invocation.action == Action::Remove {
            return Ok(Observation::RetrySafe);
        }

        let ownership = self.ownership(input)?;
        let exact = !claim.pending
            && claim.previous_path.is_none()
            && claim.revision == invocation.revision
            && metadata.permissions().mode() & 0o7777 == parse_mode(&input.mode)?
            && ownership
                .uid
                .is_none_or(|uid| metadata.uid() == uid.as_raw())
            && ownership
                .gid
                .is_none_or(|gid| metadata.gid() == gid.as_raw());
        let content_exact = if input.kind == "copied-file" {
            let source = input
                .source_path
                .as_ref()
                .context("copied entry has no source")?;
            let expected = inspect_regular_file_nofollow(source, input.max_bytes)?.digest;
            let actual = inspect_regular_file_nofollow(&input.path, input.max_bytes)?.digest;
            claim.digest == Some(expected) && expected == actual
        } else if input.kind == "symlink-tree" {
            let source = fs::canonicalize(
                input
                    .source_path
                    .as_ref()
                    .context("tree entry has no source")?,
            )?;
            let target = fs::read_link(&input.path)?;
            claim.kind == input.kind
                && target == source
                && claim.digest
                    == Some(Sha256Digest::of_bytes(
                        source.as_os_str().as_encoded_bytes(),
                    ))
        } else {
            claim.kind == input.kind
        };
        if exact && content_exact {
            Ok(Observation::Current(
                self.outputs(&invocation.id, &input.path)?,
            ))
        } else {
            Ok(Observation::RetrySafe)
        }
    }

    pub(super) fn view(&self, purpose: &str, invocation: &NativeInvocation) -> Result<Vec<u8>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct View {
            source_path: PathBuf,
            relative_path: Option<String>,
        }
        let input: View = serde_json::from_value(invocation.input.clone())?;
        let output = if purpose == "remove"
            || (purpose == "observe" && invocation.action == Action::Remove)
        {
            if purpose == "observe" {
                Observation::Absent.into_wire_json()
            } else {
                json!({})
            }
        } else {
            let path =
                resolve_storage_view_path(&input.source_path, input.relative_path.as_deref())?;
            let outputs = self.outputs(&invocation.id, &path)?;
            if purpose == "observe" {
                Observation::Current(outputs).into_wire_json()
            } else {
                outputs
            }
        };
        Ok(serde_json::to_vec(&output)?)
    }
}
