//! Hermetic test-only external image finalization for build budget checks.
//!
//! Invokes the production [`aos_image_finalizer::pipeline::finalize_image_set`]
//! pipeline against a Nix-built `unsignedImageAssembly` using a configured
//! `aos-release-signer` binary backed by `pkgs.secure-boot-test-keys`. This
//! verifies real CMS-signed kernel modules, rebuilt initrds/EROFS, signed UKIs,
//! disk formats, and declared byte budgets inside a hermetic Nix build check.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result, bail, ensure};
use aos_image_finalizer::assembly::UnsignedImageAssemblyV1;
use aos_image_finalizer::capture::capture_unsigned_assembly;
use aos_image_finalizer::pipeline::finalize_image_set;
use aos_image_finalizer::request::{ImageRequestAuthorizer, ImageSigningIntent};
use aos_image_finalizer::result::FinalizedImageKind;
use aos_image_finalizer::signer::ImageSigner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::exchange::{
    MAX_RESPONSE_BYTES, REQUEST_DOMAIN, RESPONSE_DOMAIN, read_frame, write_frame,
};
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureResponse, SignerRole, SigningRequest,
};

const MIB: u64 = 1024 * 1024;
const TEST_REGISTRY: &str = "andyl/experimental";
const TEST_PROVIDER_REVISION: &str = "test-signed-image-budget-signer-v1";

/// Finalizes an unsigned assembly with test keys and enforces every declared budget.
///
/// # Errors
///
/// Returns an error if arguments are missing, assembly capture fails, signing
/// or finalization fails, any finalized artifact exceeds its declared MiB
/// budget, or the JSON report cannot be written.
pub(super) async fn run(arguments: &[String]) -> Result<()> {
    if arguments.len() != 6 {
        bail!(
            "usage: aos-release-fleet-fixture finalize-test-assembly ASSEMBLY_ROOT RELEASE_ID SIGNER_BIN SIGNER_CONFIG WORK_DIR REPORT_PATH"
        );
    }

    let assembly_root = PathBuf::from(&arguments[0]);
    let release_id = &arguments[1];
    let signer_executable = PathBuf::from(&arguments[2]);
    let signer_config = PathBuf::from(&arguments[3]);
    let work_dir = PathBuf::from(&arguments[4]);
    let report_path = PathBuf::from(&arguments[5]);

    let mut hash_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut resolve_owner_nar_hash = |executable: &str| -> Result<String> {
        if let Some(cached) = hash_cache.get(executable) {
            return Ok(cached.clone());
        }
        let bytes =
            fs::read(executable).with_context(|| format!("reading assembly tool {executable}"))?;
        let digest = Sha256Digest::of_bytes(&bytes).to_string();
        hash_cache.insert(executable.to_owned(), digest.clone());
        Ok(digest)
    };

    let assembly =
        capture_unsigned_assembly(&assembly_root, release_id, &mut resolve_owner_nar_hash)?;
    let authorizer = TestImageAuthorizer::new(release_id, &assembly);
    let signer = ExchangeSigner {
        executable: signer_executable,
        config: signer_config,
    };

    let finalized = finalize_image_set(
        &assembly_root,
        &assembly,
        &work_dir,
        &signer,
        &authorizer,
        &mut resolve_owner_nar_hash,
    )
    .await?;

    let prepared_dir = work_dir.join("filesystem-stage/prepared");
    let root_bytes = file_size(&prepared_dir.join("root.img"))?;
    let verity_bytes = file_size(&prepared_dir.join("root.verity"))?;
    let initrd_bytes = file_size(&prepared_dir.join("initrd.img"))?;
    let recovery_initrd_a_bytes = file_size(&prepared_dir.join("recovery-a.img"))?;
    let recovery_initrd_b_bytes = file_size(&prepared_dir.join("recovery-b.img"))?;

    let artifact_size = |kind: FinalizedImageKind| -> Result<u64> {
        finalized
            .image_set
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == kind)
            .map(|artifact| artifact.size_bytes)
            .with_context(|| format!("finalized image set missing {kind:?}"))
    };

    let uki_a_bytes = artifact_size(FinalizedImageKind::UkiA)?;
    let uki_b_bytes = artifact_size(FinalizedImageKind::UkiB)?;
    let recovery_uki_a_bytes = artifact_size(FinalizedImageKind::RecoveryUkiA)?;
    let recovery_uki_b_bytes = artifact_size(FinalizedImageKind::RecoveryUkiB)?;
    let download_raw_bytes = artifact_size(FinalizedImageKind::Raw)?;
    let download_raw_xz_bytes = artifact_size(FinalizedImageKind::RawXz)?;
    let download_qcow2_bytes = artifact_size(FinalizedImageKind::Qcow2)?;
    let download_qcow2_xz_bytes = artifact_size(FinalizedImageKind::Qcow2Xz)?;
    let download_vmdk_bytes = artifact_size(FinalizedImageKind::Vmdk)?;
    let download_vmdk_xz_bytes = artifact_size(FinalizedImageKind::VmdkXz)?;
    let download_vhd_bytes = artifact_size(FinalizedImageKind::Vhd)?;
    let download_vhd_xz_bytes = artifact_size(FinalizedImageKind::VhdXz)?;
    let recovery_bundle_bytes = artifact_size(FinalizedImageKind::RecoveryBundle)?;

    let budgets = &assembly.budgets;
    let verity_mib = assembly.layout.verity_partition_mib;
    let converted_mib = budgets
        .converted_download_mib
        .context("assembly budgets missing explicit converted_download_mib")?;
    let recovery_bundle_mib = budgets
        .recovery_bundle_mib
        .context("assembly budgets missing explicit recovery_bundle_mib")?;

    check_budget("finalized root image", root_bytes, budgets.root_mib)?;
    check_budget("finalized verity tree", verity_bytes, verity_mib)?;
    check_budget("finalized normal initrd", initrd_bytes, budgets.initrd_mib)?;
    check_budget(
        "finalized recovery initrd A",
        recovery_initrd_a_bytes,
        budgets.initrd_mib,
    )?;
    check_budget(
        "finalized recovery initrd B",
        recovery_initrd_b_bytes,
        budgets.initrd_mib,
    )?;
    check_budget("finalized slot-A UKI", uki_a_bytes, budgets.uki_mib)?;
    check_budget("finalized slot-B UKI", uki_b_bytes, budgets.uki_mib)?;
    check_budget(
        "finalized recovery slot-A UKI",
        recovery_uki_a_bytes,
        budgets.uki_mib,
    )?;
    check_budget(
        "finalized recovery slot-B UKI",
        recovery_uki_b_bytes,
        budgets.uki_mib,
    )?;
    check_budget(
        "finalized raw download",
        download_raw_bytes,
        budgets.download_mib,
    )?;
    check_budget(
        "finalized raw-xz download",
        download_raw_xz_bytes,
        budgets.download_mib,
    )?;
    check_budget(
        "finalized qcow2 download",
        download_qcow2_bytes,
        converted_mib,
    )?;
    check_budget(
        "finalized qcow2-xz download",
        download_qcow2_xz_bytes,
        converted_mib,
    )?;
    check_budget(
        "finalized vmdk download",
        download_vmdk_bytes,
        converted_mib,
    )?;
    check_budget(
        "finalized vmdk-xz download",
        download_vmdk_xz_bytes,
        converted_mib,
    )?;
    check_budget("finalized vhd download", download_vhd_bytes, converted_mib)?;
    check_budget(
        "finalized vhd-xz download",
        download_vhd_xz_bytes,
        converted_mib,
    )?;
    check_budget(
        "finalized recovery bundle",
        recovery_bundle_bytes,
        recovery_bundle_mib,
    )?;

    let report = serde_json::json!({
        "schema": "aos.signed-image-budget-report/v1",
        "platform": assembly.platform.to_string(),
        "systemVariant": assembly.system_variant,
        "signingOperationCount": finalized.image_set.signing_operations.len(),
        "actual": {
            "rootBytes": root_bytes,
            "verityBytes": verity_bytes,
            "initrdBytes": initrd_bytes,
            "recoveryInitrdABytes": recovery_initrd_a_bytes,
            "recoveryInitrdBBytes": recovery_initrd_b_bytes,
            "ukiABytes": uki_a_bytes,
            "ukiBBytes": uki_b_bytes,
            "recoveryUkiABytes": recovery_uki_a_bytes,
            "recoveryUkiBBytes": recovery_uki_b_bytes,
            "downloadRawBytes": download_raw_bytes,
            "downloadRawXzBytes": download_raw_xz_bytes,
            "downloadQcow2Bytes": download_qcow2_bytes,
            "downloadQcow2XzBytes": download_qcow2_xz_bytes,
            "downloadVmdkBytes": download_vmdk_bytes,
            "downloadVmdkXzBytes": download_vmdk_xz_bytes,
            "downloadVhdBytes": download_vhd_bytes,
            "downloadVhdXzBytes": download_vhd_xz_bytes,
            "recoveryBundleBytes": recovery_bundle_bytes,
        },
        "maximumMiB": {
            "root": budgets.root_mib,
            "verity": verity_mib,
            "initrd": budgets.initrd_mib,
            "uki": budgets.uki_mib,
            "download": budgets.download_mib,
            "convertedDownload": converted_mib,
            "recoveryBundle": recovery_bundle_mib,
        },
    });
    let report_bytes = serde_json::to_vec_pretty(&report)?;
    fs::write(&report_path, report_bytes).with_context(|| {
        format!(
            "writing signed image budget report {}",
            report_path.display()
        )
    })?;
    Ok(())
}

fn file_size(path: &Path) -> Result<u64> {
    let metadata = fs::metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "expected regular file at {}",
        path.display()
    );
    Ok(metadata.len())
}

fn check_budget(label: &str, actual: u64, max_mib: u64) -> Result<()> {
    let maximum = max_mib
        .checked_mul(MIB)
        .with_context(|| format!("budget overflow for {label}"))?;
    let whole_mib = actual / MIB;
    let hundredths = (u128::from(actual % MIB) * 100) / u128::from(MIB);
    ensure!(
        actual <= maximum,
        "{label} is {actual} bytes ({whole_mib}.{hundredths:02} MiB); declared budget permits at most {maximum} bytes ({max_mib} MiB)"
    );
    Ok(())
}

struct TestImageAuthorizer {
    release_id: String,
    plan_digest: Sha256Digest,
    approval_policy_digest: Sha256Digest,
    counter: AtomicU64,
}

impl TestImageAuthorizer {
    fn new(release_id: &str, assembly: &UnsignedImageAssemblyV1) -> Self {
        let plan_seed = format!(
            "{release_id}:{}:{}",
            assembly.platform, assembly.system_variant
        );
        Self {
            release_id: release_id.to_owned(),
            plan_digest: Sha256Digest::of_bytes(plan_seed),
            approval_policy_digest: Sha256Digest::of_bytes("test-signed-image-budget-policy"),
            counter: AtomicU64::new(1),
        }
    }
}

impl ImageRequestAuthorizer for TestImageAuthorizer {
    fn authorize(&self, intent: &ImageSigningIntent<'_>) -> Result<SigningRequest> {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let key_id = match intent.role {
            SignerRole::SecureBootDb => "test-secure-boot-db",
            SignerRole::KernelModule => "test-kernel-module",
            SignerRole::PcrPolicy => "test-pcr-policy",
            other => bail!("unsupported image signer role {other:?}"),
        };
        Ok(SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.into(),
            request_id: format!("budget-check/{seq:08}"),
            nonce: format!("{seq:064x}"),
            registry: TEST_REGISTRY.into(),
            release_id: self.release_id.clone(),
            plan_digest: self.plan_digest,
            manifest_digest: None,
            role: intent.role,
            key_id: key_id.into(),
            provider_revision: TEST_PROVIDER_REVISION.into(),
            algorithm: intent.algorithm,
            operation: intent.operation,
            context: intent.context.clone(),
            payload_digest: intent.payload_digest,
            approval_policy_digest: self.approval_policy_digest,
        })
    }
}

struct ExchangeSigner {
    executable: PathBuf,
    config: PathBuf,
}

impl ExchangeSigner {
    async fn invoke(
        &self,
        request: &SigningRequest,
        input: &Path,
        output: Option<(&Path, u64)>,
    ) -> Result<SignatureResponse> {
        let executable = self.executable.clone();
        let config = self.config.clone();
        let request_bytes = canonical::to_vec(request)?;
        let input_path = input.to_path_buf();
        let output_spec = output.map(|(path, max_bytes)| (path.to_path_buf(), max_bytes));

        tokio::task::spawn_blocking(move || -> Result<SignatureResponse> {
            let payload = fs::read(&input_path)
                .with_context(|| format!("reading signing input {}", input_path.display()))?;
            let mut child = Command::new(&executable)
                .arg("--config")
                .arg(&config)
                .arg("sign-exchange-v1")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("spawning signer {}", executable.display()))?;

            {
                let mut stdin = child
                    .stdin
                    .take()
                    .context("missing stdin pipe for signer child")?;
                stdin.write_all(REQUEST_DOMAIN)?;
                write_frame(&mut stdin, &request_bytes)?;
                write_frame(&mut stdin, &payload)?;
                stdin.flush()?;
            }

            let out = child
                .wait_with_output()
                .with_context(|| format!("waiting for signer {}", executable.display()))?;
            if !out.status.success() {
                bail!(
                    "signer exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            ensure!(
                out.stderr.is_empty(),
                "signer wrote unexpected stderr: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );

            let mut reader = Cursor::new(&out.stdout);
            let mut domain = vec![0_u8; RESPONSE_DOMAIN.len()];
            std::io::Read::read_exact(&mut reader, &mut domain)
                .context("reading signer response domain")?;
            ensure!(
                domain == RESPONSE_DOMAIN,
                "signer returned unknown exchange response domain"
            );
            let response_frame = read_frame(&mut reader, MAX_RESPONSE_BYTES, "signature response")?;
            let max_output = output_spec.as_ref().map_or(0, |(_, limit)| *limit);
            let transformed = read_frame(&mut reader, max_output, "transformed output")?;
            ensure!(
                usize::try_from(reader.position())? == out.stdout.len(),
                "signer returned trailing bytes after response"
            );

            let response: SignatureResponse =
                canonical::from_slice(&response_frame, "signature response")?;
            if let Some((destination, _)) = output_spec {
                ensure!(
                    !transformed.is_empty(),
                    "transforming signer returned empty output"
                );
                let mut file = File::options()
                    .write(true)
                    .create_new(true)
                    .open(&destination)
                    .with_context(|| format!("creating {}", destination.display()))?;
                file.write_all(&transformed)?;
                file.sync_all()?;
            } else {
                ensure!(
                    transformed.is_empty(),
                    "detached signer returned unexpected transformed output"
                );
            }
            Ok(response)
        })
        .await
        .context("joining signer exchange worker")?
    }
}

#[async_trait::async_trait]
impl ImageSigner for ExchangeSigner {
    async fn transform(
        &self,
        request: &SigningRequest,
        input: &Path,
        output: &Path,
        maximum_output_bytes: u64,
    ) -> Result<SignatureResponse> {
        ensure!(
            maximum_output_bytes > 0,
            "transformed output limit must be nonzero"
        );
        self.invoke(request, input, Some((output, maximum_output_bytes)))
            .await
    }

    async fn sign_detached(
        &self,
        request: &SigningRequest,
        input: &Path,
    ) -> Result<SignatureResponse> {
        self.invoke(request, input, None).await
    }
}
