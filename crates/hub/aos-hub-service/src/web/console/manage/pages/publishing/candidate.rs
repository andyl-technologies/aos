//! Descriptions of staged releases, as `apr` writes them to `stage.json`.
//!
//! The Hub validates these again when it stores them. Checking first lets the
//! pages explain a problem next to the field that caused it.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_api as pb;
use aos_registry_format::staging::wire::{MAX_DECODED_REVISION_BYTES, decode_revision};
use aos_registry_format::staging::{StageObject, StageRecord, StageRevision};

use super::{count, size};
use crate::web::console::manage::ui;

/// Decodes the release description and proves it belongs to this stage.
pub(super) fn read_revision(stage: &pb::StagedRelease) -> Result<StageRevision, String> {
    let revision = decode_revision(&stage.revision_json, &stage.revision_gzip)
        .and_then(|revision| revision.validate().map(|()| revision))
        .map_err(|error| format!("Its description is damaged: {error}."))?;
    let matches = stage.stage_id == revision.id
        && stage.registry == revision.registry
        && stage.revision == revision.revision
        && stage.release_id == revision.release_id
        && stage.source_branch == revision.source_branch
        && stage.commit == revision.commit
        && stage.inventory_digest == revision.inventory_digest
        && stage.object_count == u64::try_from(revision.inventory.len()).unwrap_or(u64::MAX);
    if matches {
        Ok(revision)
    } else {
        Err("Its summary doesn't match its description. Reload the page in case it was just replaced.".into())
    }
}

/// Reads a pasted `stage.json` and checks that it may follow `current`.
pub(super) fn read_candidate(
    json: &str,
    registry: &str,
    current: Option<&StageRevision>,
) -> Result<StageRevision, String> {
    /// `apr` writes either the bare description or its local tracking record.
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Candidate {
        Revision(StageRevision),
        Record(StageRecord),
    }

    if json.len() > MAX_DECODED_REVISION_BYTES {
        return Err("This is larger than the 32 MiB limit.".into());
    }
    let revision = match serde_json::from_str(json) {
        Ok(Candidate::Revision(revision)) => revision,
        // Only the Hub decides the state, so the local one is ignored.
        Ok(Candidate::Record(record)) => record.revision,
        Err(_) => {
            return Err(
                "This isn't a complete stage.json file. Copy the whole file and paste it again."
                    .into(),
            );
        }
    };
    revision
        .validate()
        .map_err(|error| format!("This release description isn't valid: {error}."))?;
    if revision.registry != registry {
        return Err(format!(
            "This release was prepared for {}, not {registry}.",
            revision.registry
        ));
    }
    if revision.publication.is_empty() {
        return Err("This release isn't fully prepared yet. Finish the staging step of apr, then paste the file again.".into());
    }
    match current {
        Some(current) if revision.id != current.id => Err(
            "This file describes a different staged release. Add it as a new one instead.".into(),
        ),
        Some(current) if Some(revision.revision) != current.revision.checked_add(1) => {
            Err(format!(
                "The next revision must be {}, but this file is revision {}.",
                current.revision.saturating_add(1),
                revision.revision
            ))
        }
        None if revision.revision != 1 => Err(format!(
            "A new staged release starts at revision 1, but this file is revision {}.",
            revision.revision
        )),
        _ => Ok(revision),
    }
}

/// How two inventories differ, as added, changed, and removed file counts.
pub(super) fn compare(before: &[StageObject], after: &[StageObject]) -> (u64, u64, u64) {
    let old: BTreeMap<_, _> = before
        .iter()
        .map(|object| (object.path.as_str(), object.sha256.as_str()))
        .collect();
    let new: BTreeSet<_> = after.iter().map(|object| object.path.as_str()).collect();
    let (mut added, mut changed) = (0, 0);
    for object in after {
        match old.get(object.path.as_str()) {
            None => added += 1,
            Some(hash) if *hash != object.sha256 => changed += 1,
            Some(_) => {}
        }
    }
    let removed = old.keys().filter(|path| !new.contains(*path)).count();
    (added, changed, u64::try_from(removed).unwrap_or(u64::MAX))
}

/// Names a kind of file for people.
pub(super) fn kind_label(kind: &str) -> String {
    match kind {
        "image" | "system_image" => "System image".into(),
        "package" | "nar" | "narinfo" => "Package".into(),
        "container" | "oci_blob" | "oci_manifest" => "Container image".into(),
        "registry" | "registry_metadata" | "git_object" => "Registry data".into(),
        "tuf_metadata" => "Release signature data".into(),
        _ => ui::humanize(kind),
    }
}

/// Totals the files and bytes of each kind.
pub(super) fn summarize_kinds(inventory: &[StageObject]) -> String {
    let mut totals = BTreeMap::<String, (u64, u64)>::new();
    for object in inventory {
        let entry = totals.entry(kind_label(&object.kind)).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(object.byte_size);
    }
    totals
        .iter()
        .map(|(kind, (files, bytes))| {
            format!(
                "{kind}: {}, {}",
                count(*files, "file", "files"),
                size(*bytes)
            )
        })
        .collect::<Vec<_>>()
        .join(". ")
}

/// Returns the command that uploads what is still missing.
pub(super) fn resume_command(revision: &StageRevision) -> String {
    format!(
        "apr release {} --stage {} --stage-revision {} --resume --registry YOUR-CONFIGURED-REGISTRY",
        shell_argument(&revision.release_id),
        shell_argument(&revision.id),
        revision.revision,
    )
}

fn shell_argument(value: &str) -> String {
    let plain = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./+-".contains(&byte));
    if plain {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(path: &str, hash: &str) -> StageObject {
        StageObject {
            path: path.into(),
            sha256: hash.into(),
            byte_size: 1,
            kind: "package".into(),
            media_type: String::new(),
        }
    }

    #[test]
    fn replacements_report_exactly_what_differs() {
        let before = [object("a", "1"), object("b", "1"), object("c", "1")];
        let after = [object("a", "1"), object("b", "2"), object("d", "1")];
        assert_eq!(compare(&before, &after), (1, 1, 1));
    }

    #[test]
    fn command_arguments_cannot_break_out_of_quoting() {
        assert_eq!(shell_argument("v1.2.3"), "v1.2.3");
        assert_eq!(shell_argument("a b'; rm"), "'a b'\\''; rm'");
        assert_eq!(shell_argument(""), "''");
    }

    #[test]
    fn unreadable_descriptions_say_what_to_do() {
        let message = read_candidate("{", "acme/tools", None).err();
        assert!(message.is_some_and(|text| text.contains("Copy the whole file")));
    }
}
