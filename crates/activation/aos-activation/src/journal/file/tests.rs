//! Unit tests for file-backed activation journal durability, replay, and sealing.

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use tempfile::TempDir;

use super::*;
use crate::journal::frame::{reseal_frame, reseal_header};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TestEvent {
    state: String,
    attempt: u32,
}

impl JournalPayload for TestEvent {
    fn validate_for_journal(&self, limits: JournalLimits) -> Result<(), JournalError> {
        if self.state.len() > limits.max_string_bytes {
            return Err(JournalError::Limit(
                "test event state exceeds the string limit".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SchemaEvent {
    schema: String,
}

impl JournalPayload for SchemaEvent {
    fn validate_for_journal(&self, _limits: JournalLimits) -> Result<(), JournalError> {
        if self.schema == "schema-v1" {
            Ok(())
        } else {
            Err(JournalError::Limit(
                "schema event has an unsupported discriminator".to_string(),
            ))
        }
    }
}

fn event(state: &str, attempt: u32) -> TestEvent {
    TestEvent {
        state: state.to_string(),
        attempt,
    }
}

#[test]
fn lock_ends_with_owner_even_when_a_descriptor_is_inherited() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("execution.journal");
    let limits = JournalLimits::default();
    let opened = FileJournal::<TestEvent>::open(&path, limits).unwrap();
    let inherited = opened.journal.file.file().try_clone().unwrap();
    assert!(FileJournal::<TestEvent>::open(&path, limits).is_err());

    drop(opened);
    let reopened = FileJournal::<TestEvent>::open(&path, limits).unwrap();
    drop(reopened);

    read_locked_file::<TestEvent>(inherited.try_clone().unwrap(), &path, limits).unwrap();
    // The inherited descriptor remains open across both ownership scopes.
    // It must not keep either writer or inspection locks alive.
    let _writer = FileJournal::<TestEvent>::open(&path, limits).unwrap();
    drop(inherited);
}

#[test]
fn append_is_recovered_with_sequence_numbers() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;

    let first = journal.append(&event("intent", 1))?;
    let second = journal.append(&event("completed", 1))?;
    drop(journal);

    let reopened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    assert_eq!(reopened.recovery.discarded_torn_bytes(), 0);
    assert_eq!(reopened.recovery.records().len(), 2);
    assert_eq!(first.sequence(), 1);
    assert_eq!(second.sequence(), 2);
    assert_eq!(reopened.recovery.records()[0].sequence(), 1);
    assert_eq!(reopened.recovery.records()[1].sequence(), 2);
    assert_eq!(
        reopened.recovery.records()[1].body(),
        &event("completed", 1)
    );
    Ok(())
}

#[test]
fn recovery_discards_only_a_torn_final_frame() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;
    journal.append(&event("intent", 1))?;
    journal.append(&event("completed", 1))?;
    drop(journal);

    let complete_length = fs::metadata(&path)?.len();
    let torn_length = complete_length - 7;
    OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(torn_length)?;

    let reopened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    assert_eq!(reopened.recovery.records().len(), 1);
    assert!(reopened.recovery.discarded_torn_bytes() > 0);
    assert_eq!(fs::metadata(&path)?.len(), reopened.recovery.valid_bytes());
    assert_eq!(reopened.recovery.records()[0].body(), &event("intent", 1));
    Ok(())
}

#[test]
fn locked_read_reports_a_torn_tail_without_repairing_it() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;
    journal.append(&event("intent", 1))?;
    journal.append(&event("completed", 1))?;
    drop(journal);

    let complete_length = fs::metadata(&path)?.len();
    let torn_length = complete_length - 7;
    OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(torn_length)?;

    let snapshot =
        FileJournal::<TestEvent>::read_locked(&path, JournalLimits::default())?.into_snapshot();
    assert_eq!(snapshot.records().len(), 1);
    assert_eq!(snapshot.records()[0].body(), &event("intent", 1));
    assert!(snapshot.incomplete_tail_bytes() > 0);
    assert_eq!(
        snapshot.verified_bytes() + snapshot.incomplete_tail_bytes(),
        torn_length
    );
    assert_eq!(fs::metadata(&path)?.len(), torn_length);
    Ok(())
}

#[test]
fn locked_read_never_creates_a_missing_journal() {
    let directory = TempDir::new().expect("temporary directory must exist");
    let path = directory.path().join("missing.journal");

    let error = FileJournal::<TestEvent>::read_locked(&path, JournalLimits::default())
        .err()
        .expect("inspection must require an existing journal");

    assert!(matches!(
        error,
        JournalError::Io {
            operation: "open read-only",
            ..
        }
    ));
    assert!(!path.exists());
}

#[test]
fn locked_read_rejects_a_fifo_without_waiting_for_a_writer()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    rustix::fs::mkfifoat(rustix::fs::CWD, &path, Mode::RUSR | Mode::WUSR)?;

    let error = FileJournal::<TestEvent>::read_locked(&path, JournalLimits::default())
        .err()
        .expect("a FIFO must fail regular-file validation");

    assert!(matches!(error, JournalError::Limit(_)));
    Ok(())
}

#[test]
fn recovery_preserves_a_complete_corrupt_frame() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;
    journal.append(&event("intent", 1))?;
    drop(journal);

    let complete_length = fs::metadata(&path)?.len();
    let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
    file.seek(SeekFrom::End(-1))?;
    let mut final_byte = [0_u8; 1];
    file.read_exact(&mut final_byte)?;
    file.seek(SeekFrom::End(-1))?;
    file.write_all(&[final_byte[0] ^ 1])?;
    file.sync_all()?;
    drop(file);

    let snapshot_error = FileJournal::<TestEvent>::read_locked(&path, JournalLimits::default())
        .err()
        .expect("read-only inspection must report a corrupt complete frame");
    assert!(matches!(snapshot_error, JournalError::Corrupt { .. }));
    assert_eq!(fs::metadata(&path)?.len(), complete_length);

    let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
        .expect_err("a complete frame with changed body bytes must be corruption");
    assert!(matches!(error, JournalError::Corrupt { .. }));
    assert_eq!(fs::metadata(&path)?.len(), complete_length);
    Ok(())
}

#[test]
fn body_limits_apply_before_an_append() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let limits = JournalLimits {
        max_body_bytes: 24,
        ..JournalLimits::default()
    };
    let opened = FileJournal::<TestEvent>::open(&path, limits)?;
    let mut journal = opened.journal;

    let error = journal
        .append(&event("a state name that exceeds the frame limit", 1))
        .expect_err("oversized event must be rejected before writing");
    assert!(matches!(error, JournalError::Limit(_)));
    assert_eq!(fs::metadata(&path)?.len(), 0);
    Ok(())
}

#[test]
fn writer_lock_excludes_recovery_and_another_writer() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let first = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;

    let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
        .expect_err("an active writer must exclude recovery and another writer");
    assert!(matches!(
        error,
        JournalError::Io {
            operation: "acquire exclusive lock",
            ..
        }
    ));
    drop(first);

    assert!(FileJournal::<TestEvent>::open(&path, JournalLimits::default()).is_ok());
    Ok(())
}

#[test]
fn writer_lock_excludes_a_racing_locked_read() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let writer = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;

    let error = FileJournal::<TestEvent>::read_locked(&path, JournalLimits::default())
        .err()
        .expect("inspection must not race an active writer");

    assert!(matches!(
        error,
        JournalError::Io {
            operation: "acquire shared lock",
            ..
        }
    ));
    drop(writer);
    Ok(())
}

#[test]
fn new_journal_has_private_permissions() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;

    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    drop(opened);
    Ok(())
}

#[test]
fn existing_journal_with_broad_permissions_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    fs::write(&path, [])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;

    let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
        .expect_err("protected execution data must not be group-readable");
    assert!(matches!(error, JournalError::Limit(_)));
    Ok(())
}

#[test]
fn complete_frame_with_invalid_body_invariants_is_preserved()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<SchemaEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;
    journal.append(&SchemaEvent {
        schema: "schema-v1".to_string(),
    })?;
    drop(journal);
    let complete_length = fs::metadata(&path)?.len();

    rewrite_body_same_length(&path, b"schema-v1", b"schema-x1")?;
    let error = FileJournal::<SchemaEvent>::open(&path, JournalLimits::default())
        .expect_err("a complete frame with an unsupported schema must be corrupt");
    assert!(matches!(error, JournalError::Corrupt { .. }));
    assert_eq!(fs::metadata(&path)?.len(), complete_length);
    Ok(())
}

#[test]
fn changed_final_length_is_corruption_instead_of_a_torn_tail()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = one_record_journal(&directory)?;
    let complete_length = fs::metadata(&path)?.len();
    rewrite_header(&path, false, |header| {
        let mut encoded_length = [0_u8; 4];
        encoded_length.copy_from_slice(&header[12..16]);
        let increased_length = u32::from_be_bytes(encoded_length).saturating_add(1);
        header[12..16].copy_from_slice(&increased_length.to_be_bytes());
    })?;

    let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
        .expect_err("a changed body length must fail its header checksum");
    assert!(matches!(error, JournalError::Corrupt { .. }));
    assert_eq!(fs::metadata(&path)?.len(), complete_length);
    Ok(())
}

#[test]
fn changed_sequence_is_corruption_even_with_a_valid_header_checksum()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = one_record_journal(&directory)?;
    rewrite_header(&path, true, |header| header[23] ^= 1)?;

    let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
        .expect_err("an unexpected sequence must be corrupt");
    assert!(matches!(error, JournalError::Corrupt { .. }));
    Ok(())
}

#[test]
fn appended_frames_use_the_current_header_layout() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = one_record_journal(&directory)?;
    let bytes = fs::read(&path)?;

    assert_eq!(&bytes[..8], b"AOSJNL2\n");
    assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 2);
    let body_length = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    assert_eq!(bytes.len(), HEADER_LENGTH + usize::try_from(body_length)?);
    assert_eq!(HEADER_LENGTH, 88);
    Ok(())
}

#[test]
fn earlier_format_journal_is_rejected_without_modification()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");

    // A complete earlier-format frame and a fragment shorter than a
    // current header must both be reported, never treated as torn tails.
    for length in [200, 40] {
        let mut bytes = b"AOSJNL1\n".to_vec();
        bytes.resize(length, 0);
        write_private(&path, &bytes)?;

        let error = FileJournal::<TestEvent>::open(&path, JournalLimits::default())
            .expect_err("an earlier journal format must not be read");
        assert!(matches!(
            &error,
            JournalError::UnsupportedFormat { offset: 0, format } if format == "AOSJNL1"
        ));
        assert!(error.to_string().contains("unsupported format AOSJNL1"));
        assert!(FileJournal::<TestEvent>::read_unlocked(&path, JournalLimits::default()).is_err());
        assert_eq!(fs::read(&path)?, bytes);
    }
    Ok(())
}

#[test]
fn total_record_limit_bounds_recovery_memory() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let limits = JournalLimits {
        max_records: 1,
        ..JournalLimits::default()
    };
    let opened = FileJournal::<TestEvent>::open(&path, limits)?;
    let mut journal = opened.journal;
    journal.append(&event("intent", 1))?;

    let error = journal
        .append(&event("completed", 1))
        .expect_err("the second record must exceed the journal limit");
    assert!(matches!(error, JournalError::Limit(_)));
    Ok(())
}

#[test]
fn capacity_check_reserves_future_record_slots_before_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let limits = JournalLimits {
        max_records: 4,
        ..JournalLimits::default()
    };
    let opened = FileJournal::<TestEvent>::open(&path, limits)?;
    let mut journal = opened.journal;
    journal.append(&event("planned", 0))?;

    let error = journal
        .ensure_capacity(4)
        .expect_err("dispatch must not consume more slots than remain");
    assert!(matches!(error, JournalError::Limit(_)));
    assert_eq!(
        File::open(&path)?.metadata()?.len(),
        fs::metadata(&path)?.len()
    );
    Ok(())
}

#[test]
fn capacity_check_uses_maximum_frame_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TempDir::new()?;
    let path = directory.path().join("execution.journal");
    let maximum_frame = u64::try_from(HEADER_LENGTH + 128)?;
    let limits = JournalLimits {
        max_body_bytes: 128,
        max_records: 4,
        max_file_bytes: maximum_frame * 2,
        ..JournalLimits::default()
    };
    let opened = FileJournal::<TestEvent>::open(&path, limits)?;
    let mut journal = opened.journal;
    journal.append(&event("planned", 0))?;
    let length_before = fs::metadata(&path)?.len();

    let error = journal
        .ensure_capacity(2)
        .expect_err("maximum outcome frames must fit before dispatch");
    assert!(matches!(error, JournalError::Limit(_)));
    assert_eq!(fs::metadata(&path)?.len(), length_before);
    Ok(())
}

fn one_record_journal(directory: &TempDir) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = directory.path().join("execution.journal");
    let opened = FileJournal::<TestEvent>::open(&path, JournalLimits::default())?;
    let mut journal = opened.journal;
    journal.append(&event("intent", 1))?;
    drop(journal);
    Ok(path)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn rewrite_header(
    path: &Path,
    refresh_checksum: bool,
    mutate: impl FnOnce(&mut [u8; HEADER_LENGTH]),
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = [0_u8; HEADER_LENGTH];
    file.read_exact(&mut header)?;
    mutate(&mut header);
    if refresh_checksum {
        reseal_header(&mut header);
    }
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.sync_all()?;
    Ok(())
}

fn rewrite_body_same_length(
    path: &Path,
    from: &[u8],
    to: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(from.len(), to.len());
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let position = bytes
        .windows(from.len())
        .position(|window| window == from)
        .expect("test frame must contain the schema text");
    bytes[position..position + from.len()].copy_from_slice(to);
    reseal_frame(&mut bytes);

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}
