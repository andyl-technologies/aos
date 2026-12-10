//! Unit tests for push ordering, upload admission, and multipart resume.

use aos_nix::PathInfo;
use sha2::Digest as _;

use super::multipart::{
    MAX_MULTIPART_PART_SIZE, MAX_MULTIPART_PARTS, MIN_MULTIPART_PART_SIZE, upload_multipart_source,
};
use super::order::order_path_infos_for_import;
use super::{PreparedUpload, upload_prepared, use_multipart_after_admission};

struct MaliciousNegotiationBackend {
    part_size: u64,
    initiated: std::sync::atomic::AtomicUsize,
    aborted: std::sync::atomic::AtomicUsize,
    uploaded: std::sync::atomic::AtomicUsize,
    completed: std::sync::atomic::AtomicUsize,
    admitted: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    resume_root: Option<std::path::PathBuf>,
    failed_part: std::sync::Mutex<Option<u32>>,
    missing_session: std::sync::atomic::AtomicBool,
    accepted_parts: std::sync::Mutex<Vec<u32>>,
    final_identity: std::sync::Mutex<Option<crate::backend::StaticFileIdentity>>,
}

impl MaliciousNegotiationBackend {
    fn new(part_size: u64) -> Self {
        Self {
            part_size,
            initiated: std::sync::atomic::AtomicUsize::new(0),
            aborted: std::sync::atomic::AtomicUsize::new(0),
            uploaded: std::sync::atomic::AtomicUsize::new(0),
            completed: std::sync::atomic::AtomicUsize::new(0),
            admitted: std::sync::Mutex::new(Vec::new()),
            resume_root: None,
            failed_part: std::sync::Mutex::new(None),
            missing_session: std::sync::atomic::AtomicBool::new(false),
            accepted_parts: std::sync::Mutex::new(Vec::new()),
            final_identity: std::sync::Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl crate::backend::CacheBackend for MaliciousNegotiationBackend {
    async fn exists(&self, _relative_path: &str) -> anyhow::Result<bool> {
        anyhow::bail!("unused test operation")
    }

    async fn static_file_identity(
        &self,
        _path: &str,
    ) -> anyhow::Result<Option<crate::backend::StaticFileIdentity>> {
        Ok(self.final_identity.lock().unwrap().clone())
    }

    async fn put_static_file(
        &self,
        _relative_path: &str,
        _source: &std::path::Path,
        _content_type: Option<&str>,
        _cache_control: Option<&str>,
        _content_disposition: Option<&str>,
        _sha256: Option<&str>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("unused test operation")
    }

    async fn get_narinfo(&self, _store_hash: &str) -> anyhow::Result<String> {
        anyhow::bail!("unused test operation")
    }

    async fn put_narinfo(&self, _store_hash: &str, _content: &str) -> anyhow::Result<()> {
        anyhow::bail!("unused test operation")
    }

    async fn get_nar(&self, _url: &str) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("unused test operation")
    }

    async fn put_nar(&self, _filename: &str, _data: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("unused test operation")
    }

    async fn query_missing(&self, _store_hashes: &[&str]) -> anyhow::Result<Vec<String>> {
        anyhow::bail!("unused test operation")
    }

    async fn ensure_cache_info(&self, _store_dir: &str) -> anyhow::Result<()> {
        anyhow::bail!("unused test operation")
    }

    async fn put_cache_info(&self, _content: &str) -> anyhow::Result<()> {
        anyhow::bail!("unused test operation")
    }

    fn as_hub_upload(&self) -> Option<&dyn crate::backend::HubUploadCache> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl crate::backend::HubUploadCache for MaliciousNegotiationBackend {
    async fn create_object_upload(
        &self,
        _path: &str,
        _size: u64,
    ) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    async fn upload_to_admitted_url(&self, url: &str, data: &[u8]) -> anyhow::Result<()> {
        self.admitted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((url.to_string(), data.to_vec()));
        Ok(())
    }

    async fn create_object_uploads(
        &self,
        _uploads: &[(String, u64)],
    ) -> anyhow::Result<std::collections::HashMap<String, crate::backend::ObjectUploadAdmission>>
    {
        Ok(std::collections::HashMap::new())
    }

    async fn register_narinfos(
        &self,
        _narinfos: &[crate::backend::UploadedNarinfo],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn supports_multipart(&self) -> bool {
        true
    }

    fn multipart_resume_namespace(&self) -> Option<String> {
        self.resume_root.as_ref().map(|_| "test-hub".to_owned())
    }

    fn multipart_resume_directory(&self) -> Option<std::path::PathBuf> {
        self.resume_root.clone()
    }

    async fn initiate_multipart(
        &self,
        _nar_path: &str,
        _size: u64,
        _sha256: Option<&str>,
    ) -> anyhow::Result<(String, u64)> {
        self.initiated
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(("malicious-upload".to_string(), self.part_size))
    }

    async fn upload_part(
        &self,
        _nar_path: &str,
        _upload_id: &str,
        part_number: u32,
        _data: &[u8],
    ) -> anyhow::Result<(u32, String)> {
        if self
            .missing_session
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(crate::backend::MultipartSessionExpired.into());
        }
        if self
            .failed_part
            .lock()
            .unwrap()
            .is_some_and(|failed| failed == part_number)
        {
            return Err(
                std::io::Error::new(std::io::ErrorKind::NotFound, "injected interruption").into(),
            );
        }
        self.accepted_parts.lock().unwrap().push(part_number);
        self.uploaded
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((part_number, "etag".to_string()))
    }

    async fn complete_multipart(
        &self,
        _nar_path: &str,
        _upload_id: &str,
        _parts: &[(u32, String)],
    ) -> anyhow::Result<()> {
        self.completed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn abort_multipart(&self, _nar_path: &str, _upload_id: &str) -> anyhow::Result<()> {
        self.aborted
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

fn info(path: &str, references: &[&str]) -> PathInfo {
    PathInfo {
        path: path.to_string(),
        nar_hash: "sha256:fixture".to_string(),
        nar_size: 1,
        references: references
            .iter()
            .map(|reference| reference.to_string())
            .collect(),
        deriver: None,
        signatures: Vec::new(),
    }
}

#[test]
fn import_order_places_references_before_referrers() {
    let dep = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib";
    let app = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app";
    let mut infos = vec![info(app, &[dep]), info(dep, &[])];

    order_path_infos_for_import(&mut infos);

    let paths: Vec<&str> = infos.iter().map(|info| info.path.as_str()).collect();
    assert_eq!(paths, vec![dep, app]);
}

#[test]
fn multipart_follows_admission_instead_of_a_local_size_threshold() {
    assert!(use_multipart_after_admission(None, true));
    assert!(!use_multipart_after_admission(Some("https://upload"), true));
    assert!(!use_multipart_after_admission(None, false));
}

#[test]
fn import_order_handles_transitive_references() {
    let leaf = "/nix/store/cccccccccccccccccccccccccccccccc-leaf";
    let middle = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-middle";
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root";
    let mut infos = vec![
        info(root, &[middle]),
        info(middle, &[leaf]),
        info(leaf, &[]),
    ];

    order_path_infos_for_import(&mut infos);

    let paths: Vec<&str> = infos.iter().map(|info| info.path.as_str()).collect();
    assert_eq!(paths, vec![leaf, middle, root]);
}

#[tokio::test]
async fn admitted_upload_preserves_direct_origin_ticket_for_batch_settlement() {
    let backend = MaliciousNegotiationBackend::new(MIN_MULTIPART_PART_SIZE as u64);
    let prepared = PreparedUpload {
        store_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        compressed: b"compressed-nar".to_vec(),
        file_size: 14,
        nar_filename: "fixture.nar.zst".to_string(),
        nar_path: "nar/fixture.nar.zst".to_string(),
        narinfo_text: "StorePath: /nix/store/fixture".to_string(),
    };
    let admission = crate::backend::ObjectUploadAdmission {
        upload_url: "https://origin.example/upload".to_string(),
        upload_ticket_id: "ticket-1".to_string(),
        requires_observation: true,
    };

    let (size, narinfo) = upload_prepared(
        &backend,
        prepared,
        Some(&admission),
        &crate::bandwidth::BandwidthLimiter::new(0),
    )
    .await
    .unwrap();

    assert_eq!(size, 14);
    assert_eq!(narinfo.nar_upload_ticket_id, "ticket-1");
    assert_eq!(
        backend
            .admitted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_slice(),
        &[(
            "https://origin.example/upload".to_string(),
            b"compressed-nar".to_vec()
        )]
    );
}

#[tokio::test]
async fn malicious_backend_geometry_aborts_without_parts_or_completion() {
    let excessive_part_count = MIN_MULTIPART_PART_SIZE
        .checked_mul(MAX_MULTIPART_PARTS)
        .and_then(|size| size.checked_add(1))
        .unwrap();
    for (part_size, payload_len) in [
        (0, 32 * 1024 * 1024),
        (u64::MAX, 32 * 1024 * 1024),
        ((MIN_MULTIPART_PART_SIZE - 1) as u64, 32 * 1024 * 1024),
        ((MAX_MULTIPART_PART_SIZE + 1) as u64, 32 * 1024 * 1024),
        (MIN_MULTIPART_PART_SIZE as u64, excessive_part_count),
    ] {
        let backend = MaliciousNegotiationBackend::new(part_size);
        let source = tempfile::NamedTempFile::new().unwrap();
        source.as_file().set_len(payload_len as u64).unwrap();
        assert!(
            upload_multipart_source(
                &backend,
                "nar/malicious.nar",
                aos_transfer::MultipartSource::File(source.path().to_path_buf()),
                None,
            )
            .await
            .is_err()
        );
        assert_eq!(
            backend.initiated.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(backend.aborted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            backend.uploaded.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            backend.completed.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
}

#[tokio::test]
async fn durable_multipart_reuses_session_and_only_transfers_missing_parts() -> anyhow::Result<()> {
    let temporary = tempfile::tempdir()?;
    let mut backend = MaliciousNegotiationBackend::new(MIN_MULTIPART_PART_SIZE as u64);
    backend.resume_root = Some(temporary.path().to_path_buf());
    *backend.failed_part.lock().unwrap() = Some(2);
    let source = aos_transfer::MultipartSource::bytes(vec![7; MIN_MULTIPART_PART_SIZE + 1]);

    assert!(
        upload_multipart_source(&backend, "nar/exact", source.clone(), None)
            .await
            .is_err()
    );
    assert_eq!(*backend.accepted_parts.lock().unwrap(), vec![1]);
    assert_eq!(backend.aborted.load(std::sync::atomic::Ordering::SeqCst), 0);
    *backend.failed_part.lock().unwrap() = None;
    upload_multipart_source(&backend, "nar/exact", source, None).await?;

    assert_eq!(*backend.accepted_parts.lock().unwrap(), vec![1, 2]);
    assert_eq!(
        backend.initiated.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        backend.completed.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    Ok(())
}

#[tokio::test]
async fn expired_session_restarts_only_after_provider_confirms_absence() -> anyhow::Result<()> {
    let temporary = tempfile::tempdir()?;
    let mut backend = MaliciousNegotiationBackend::new(MIN_MULTIPART_PART_SIZE as u64);
    backend.resume_root = Some(temporary.path().to_path_buf());
    backend
        .missing_session
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let source = aos_transfer::MultipartSource::bytes(vec![9; MIN_MULTIPART_PART_SIZE]);

    upload_multipart_source(&backend, "nar/expired", source, None).await?;

    assert_eq!(
        backend.initiated.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(
        backend.completed.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(backend.aborted.load(std::sync::atomic::Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn completed_object_recovers_checkpoint_before_admitting_new_transfer() -> anyhow::Result<()>
{
    let temporary = tempfile::tempdir()?;
    let mut backend = MaliciousNegotiationBackend::new(MIN_MULTIPART_PART_SIZE as u64);
    backend.resume_root = Some(temporary.path().to_path_buf());
    let bytes = vec![3; MIN_MULTIPART_PART_SIZE];
    let digest = hex::encode(sha2::Sha256::digest(&bytes));
    let journal = crate::upload_resume::ResumeJournal::open_at(
        temporary.path().to_path_buf(),
        "test-hub",
        "nar/complete",
        bytes.len() as u64,
        &digest,
    )?;
    journal.write(&crate::upload_resume::Checkpoint {
        upload_id: "completed-session".into(),
        part_size: MIN_MULTIPART_PART_SIZE as u64,
        parts: vec![(1, "etag".into())],
    })?;
    drop(journal);
    *backend.final_identity.lock().unwrap() = Some(crate::backend::StaticFileIdentity {
        byte_size: bytes.len() as u64,
        sha256: digest,
    });

    upload_multipart_source(
        &backend,
        "nar/complete",
        aos_transfer::MultipartSource::bytes(bytes),
        None,
    )
    .await?;

    assert_eq!(
        backend.initiated.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        std::fs::read_dir(temporary.path())?
            .filter_map(Result::ok)
            .filter(|entry| entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "json"))
            .count(),
        0
    );
    Ok(())
}
