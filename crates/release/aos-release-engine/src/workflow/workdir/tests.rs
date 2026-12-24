//! Unit tests for release work-directory layout, phases, discovery, and no-clobber I/O.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;

use super::discovery::select_implicit;
use super::{
    JOURNAL_FILE, Phase, ReleaseIndex, SelectionMode, WORK_INDEX, WorkDir, destination_slug,
    digest_string, rename_noreplace, write_new_file,
};

fn index(created_at: &str) -> ReleaseIndex {
    ReleaseIndex {
        schema_version: WORK_INDEX.to_owned(),
        registry: "andyl/experimental".to_owned(),
        version: "2026.9.0-dev.20260929.1".to_owned(),
        release_id: "release-2026.9.0-dev.20260929.1".to_owned(),
        config_digest: digest_string(b"config"),
        created_at: created_at.to_owned(),
        latest_journal: None,
    }
}

#[test]
fn destination_slugs_replace_the_role_separator() {
    assert_eq!(destination_slug("production/stable"), "production-stable");
    assert_eq!(destination_slug("staging/edge"), "staging-edge");
    assert_eq!(
        destination_slug("production/stable-2026.3"),
        "production-stable-2026.3"
    );
}

#[test]
fn layout_paths_follow_the_documented_tree() -> Result<()> {
    let work = WorkDir::new(Path::new("/work/release-1"))?;
    assert_eq!(
        work.publication_receipt("production/stable"),
        PathBuf::from("/work/release-1/publish/production-stable/published/receipt.json")
    );
    assert_eq!(
        work.phase("production/stable", Phase::Rollout(2)),
        PathBuf::from("/work/release-1/qualification/production-stable/rollout-2")
    );
    assert_eq!(
        work.ring_receipt("staging/edge", 1),
        PathBuf::from("/work/release-1/channels/staging-edge/ring-1/channel-receipt.json")
    );
    assert_eq!(
        work.completion_approval("production/stable", "evidence-1"),
        PathBuf::from("/work/release-1/channels/production-stable/completion-evidence-1.json")
    );
    assert_eq!(
        work.relative(&work.finalized_journal()),
        "finalized/release-journal.jsonl"
    );
    assert_eq!(
        work.relative(&work.tuf_metadata("production/candidate")),
        "publish/production-candidate/tuf/metadata"
    );
    assert_eq!(
        work.relative(&work.surface_overlay("staging/edge")),
        "publish/staging-edge/timestamp/overlay"
    );
    Ok(())
}

#[test]
fn phase_parser_accepts_all_hold_points_and_rejects_invalid_spellings() -> Result<()> {
    assert_eq!(Phase::parse("staging")?, Phase::Staging);
    assert_eq!(Phase::parse("rollout-1")?, Phase::Rollout(1));
    assert_eq!(Phase::parse("rollout-4")?, Phase::Rollout(4));
    assert_eq!(Phase::parse("complete")?, Phase::Complete);
    assert!(Phase::parse("rollout-0").is_err());
    assert!(Phase::parse("rollout").is_err());
    assert!(Phase::parse("unknown").is_err());
    Ok(())
}

#[test]
fn implicit_selection_fails_closed_when_multiple_active_releases_exist() -> Result<()> {
    let root = tempfile::tempdir()?;
    let older = WorkDir::new(&root.path().join("release-older"))?;
    let newer = WorkDir::new(&root.path().join("release-newer"))?;
    fs::create_dir_all(older.root())?;
    fs::create_dir_all(newer.root())?;
    let mut older_index = index("2026-09-01T00:00:00Z");
    older_index.release_id = "release-older".to_owned();
    let mut newer_index = index("2026-09-02T00:00:00Z");
    newer_index.release_id = "release-newer".to_owned();
    older.create_index(&older_index)?;
    newer.create_index(&newer_index)?;
    assert!(newer.create_index(&index("2026-09-03T00:00:00Z")).is_err());
    assert_eq!(newer.read_index()?, newer_index);

    // Two active releases without --work must fail closed listing both workdirs.
    for mode in [SelectionMode::ActiveOnly, SelectionMode::ReadOnly] {
        let error = select_implicit(root.path(), mode)
            .expect_err("multiple active releases must fail closed")
            .to_string();
        assert!(error.contains("release-older"), "{error}");
        assert!(error.contains("release-newer"), "{error}");
        assert!(error.contains("--work"), "{error}");
    }

    // Removing one leaves a single active release which selects cleanly.
    fs::remove_dir_all(older.root())?;
    assert_eq!(
        select_implicit(root.path(), SelectionMode::ActiveOnly)?,
        newer
    );
    assert_eq!(
        select_implicit(root.path(), SelectionMode::ReadOnly)?,
        newer
    );

    let journal = newer.build_journal();
    newer.record_latest_journal(&journal)?;
    assert_eq!(
        newer.read_index()?.latest_journal.as_deref(),
        Some("build/release-journal.jsonl")
    );

    // Once the only release becomes terminal (Failed), ActiveOnly and
    // ReadOnly (which only falls back to Completed) both fail closed with
    // guidance to pass --work or run list.
    let plan = crate::workflow::testing::sample_plan("release-2026.9.0-dev.20260930.1")?;
    let plan_bytes = canonical::to_vec(&plan)?;
    write_new_file(&newer.plan(), &plan_bytes)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let planned = aos_release_format::state::JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 1,
        previous_entry_digest: None,
        plan_digest,
        manifest_digest: None,
        prior_state: None,
        new_state: aos_release_format::state::ReleaseState::Planned,
        destination: None,
        operation_ids: Vec::new(),
        attachments: Vec::new(),
        recorded_at: "2026-09-02T00:00:00Z".to_owned(),
    };
    let failed = aos_release_format::state::JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 2,
        previous_entry_digest: Some(planned.digest()?),
        plan_digest,
        manifest_digest: None,
        prior_state: Some(aos_release_format::state::ReleaseState::Planned),
        new_state: aos_release_format::state::ReleaseState::Failed,
        destination: None,
        operation_ids: vec!["abort".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-09-02T00:05:00Z".to_owned(),
    };
    let mut lines = Vec::new();
    for entry in [&planned, &failed] {
        lines.extend_from_slice(&canonical::to_vec(entry)?);
        lines.push(b'\n');
    }
    write_new_file(&newer.abort_journal(), &lines)?;
    newer.record_latest_journal(&newer.abort_journal())?;
    assert_eq!(
        newer.read_index()?.latest_journal.as_deref(),
        Some(JOURNAL_FILE)
    );
    assert!(newer.journal().is_file());
    assert!(!newer.journal().symlink_metadata()?.file_type().is_symlink());

    assert!(select_implicit(root.path(), SelectionMode::ActiveOnly).is_err());
    assert!(select_implicit(root.path(), SelectionMode::ReadOnly).is_err());
    Ok(())
}

#[test]
fn orphaned_tmp_staging_dirs_are_cleaned_without_touching_committed_outputs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let work = WorkDir::new(&root.path().join("release-2026.10.0"))?;
    fs::create_dir_all(work.join("images/x86_64-linux/.tmp-image-orphan/nested"))?;
    fs::write(
        work.join("images/x86_64-linux/.tmp-image-orphan/nested/part"),
        b"partial",
    )?;
    fs::create_dir_all(work.join("images/x86_64-linux/server/finalized"))?;
    fs::write(
        work.join("images/x86_64-linux/server/finalized/finalized-image-set.json"),
        b"{}",
    )?;
    fs::create_dir_all(work.join("containers/aos/aos/.tmp-container-orphan"))?;
    fs::create_dir_all(work.join("containers/aos/aos/finalized"))?;
    fs::write(
        work.join("containers/aos/aos/finalized/container-release.json"),
        b"{}",
    )?;
    fs::create_dir_all(work.join(".tmp-cache-orphan"))?;

    let removed = work.cleanup_orphaned_staging()?;
    assert_eq!(removed, 3);
    assert!(!work.join("images/x86_64-linux/.tmp-image-orphan").exists());
    assert!(
        !work
            .join("containers/aos/aos/.tmp-container-orphan")
            .exists()
    );
    assert!(!work.join(".tmp-cache-orphan").exists());
    // Committed immutable outputs remain intact.
    assert!(
        work.join("images/x86_64-linux/server/finalized/finalized-image-set.json")
            .is_file()
    );
    assert!(
        work.join("containers/aos/aos/finalized/container-release.json")
            .is_file()
    );
    Ok(())
}

#[test]
fn new_files_and_renames_never_replace() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("nested/file.json");
    write_new_file(&path, b"first")?;
    assert!(write_new_file(&path, b"second").is_err());
    let moved = root.path().join("moved.json");
    rename_noreplace(&path, &moved)?;
    write_new_file(&path, b"third")?;
    assert!(rename_noreplace(&path, &moved).is_err());
    assert_eq!(fs::read(&moved)?, b"first");
    Ok(())
}
