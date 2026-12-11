//! Closed unsigned-image assembly manifest.
//!
//! Current v3 assemblies include the resolved kernel configuration, exact
//! initrd contract, and native deployment bundles as captured
//! inputs. Archived v1 assemblies retain their original file contract.
//!
//! ```json
//! {"schema_version":"aos.image.unsigned-assembly/v1",
//!  "platform":"x86_64-linux","system_variant":"production",
//!  "files":[{"id":"kernel","kind":"kernel","path":"inputs/kernel.nar",
//!  "size_bytes":1,"sha256":"sha256:..."}]}
//! ```

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use aos_release_format::artifact::{BundlePath, require_identifier, require_store_path};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::platform::Platform;
use serde::{Deserialize, Serialize};

use crate::initrd_contract::InitrdStageContractV1;

/// Schema for deterministic public-only image inputs.
pub const UNSIGNED_IMAGE_ASSEMBLY_V1: &str = "aos.image.unsigned-assembly/v1";

/// Current assembly schema requiring the checked image and native deployments.
pub const UNSIGNED_IMAGE_ASSEMBLY_V3: &str = "aos.image.unsigned-assembly/v3";

/// Required deterministic input or public trust artifact.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssemblyFileKind {
    /// Linux kernel output, including its embedded module authority.
    Kernel,
    /// Resolved configuration of the exact built kernel; required by v3.
    KernelConfig,
    /// Unsigned normal initrd input.
    Initrd,
    /// Canonical stage and handoff contract for the normal initrd.
    InitrdContract,
    /// Captured native initrd deployment transaction input.
    InitrdTransaction,
    /// Captured native initrd deployment packages input.
    InitrdPackages,
    /// Captured native initrd deployment admission input.
    InitrdAdmission,
    /// Captured native initrd deployment admissiondigest input.
    InitrdAdmissionDigest,
    /// Captured native initrd deployment evaluation input.
    InitrdEvaluation,
    /// Captured native host deployment transaction input.
    HostTransaction,
    /// Captured native host deployment packages input.
    HostPackages,
    /// Captured native host deployment admission input.
    HostAdmission,
    /// Captured native host deployment admissiondigest input.
    HostAdmissionDigest,
    /// Captured native host deployment evaluation input.
    HostEvaluation,
    /// Captured native host deployment installed input.
    HostInstalled,
    /// Unsigned immutable root filesystem input.
    RootFilesystem,
    /// Deterministic dm-verity hash tree for the unsigned root.
    VerityTree,
    /// ASCII dm-verity root hash for the unsigned root.
    VerityRootHash,
    /// Unsigned systemd-boot PE input.
    Bootloader,
    /// sd-stub PE input used to construct normal and recovery UKIs.
    UkiStub,
    /// Normal UKI os-release section.
    OsRelease,
    /// Recovery slot-A initrd template excluding release-time signatures.
    RecoveryInitrdA,
    /// Recovery slot-B initrd template excluding release-time signatures.
    RecoveryInitrdB,
    /// Recovery slot-A UKI os-release section.
    RecoveryOsReleaseA,
    /// Recovery slot-B UKI os-release section.
    RecoveryOsReleaseB,
    /// Public Secure Boot db certificate.
    SecureBootCertificate,
    /// Public kernel-module X.509 certificate.
    ModuleCertificate,
    /// Public PCR-policy verification key.
    PcrPublicKey,
    /// Public firmware enrollment artifacts.
    FirmwareEnrollment,
}

/// One exact regular file in the captured assembly directory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyFileV1 {
    /// Stable input identity.
    pub id: String,
    /// Closed input purpose.
    pub kind: AssemblyFileKind,
    /// Relative regular-file path beneath the assembly root.
    pub path: BundlePath,
    /// Exact file length.
    pub size_bytes: u64,
    /// SHA-256 of exact input bytes.
    pub sha256: Sha256Digest,
}

/// One exact AOS-built executable the external finalizer may invoke.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyToolV1 {
    /// Closed tool purpose, such as `ukify` or `qemu-img`.
    pub id: String,
    /// Exact executable path in the Nix store.
    pub executable: String,
    /// NAR hash of the executable's owning output.
    pub owner_nar_hash: String,
    /// Closed public process environment required by this AOS-built tool.
    pub environment: BTreeMap<String, String>,
}

/// Complete public-only finalization input for one Linux architecture.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedImageAssemblyV1 {
    /// Exact schema identifier.
    pub schema_version: String,
    /// Immutable release identity.
    pub release_id: String,
    /// Release version embedded in image metadata.
    pub version: String,
    /// Exact Linux target.
    pub platform: Platform,
    /// Public system variant.
    pub system_variant: String,
    /// Exact kernel release used for module signatures.
    pub kernel_release: String,
    /// Recovery environment compatibility ABI.
    pub recovery_abi: u64,
    /// Monotonic SBAT generation.
    pub sbat_generation: u64,
    /// Public SBAT component identity embedded in every finalized UKI.
    pub sbat: SbatPolicyV1,
    /// Exact normal and recovery kernel command lines.
    pub command_lines: ImageCommandLinesV1,
    /// External role assigned to each image signing purpose.
    pub signer_roles: ImageSignerRolesV1,
    /// Deterministic disk, partition, and ESP layout.
    pub layout: ImageLayoutV1,
    /// Fail-closed maximum artifact sizes.
    pub budgets: ImageBudgetsV1,
    /// Checked stage and handoff facts for the unsigned initrd input required
    /// by v3 assemblies. Finalized rebuilt archive bytes have their own output
    /// artifact identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_contract: Option<InitrdStageContractV1>,
    /// Sorted exact assembly files.
    pub files: Vec<AssemblyFileV1>,
    /// Sorted exact AOS-built tools.
    pub tools: Vec<AssemblyToolV1>,
}

/// Exact command lines embedded in the finalized UKIs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageCommandLinesV1 {
    /// Slot-A normal boot command line.
    pub slot_a: String,
    /// Slot-B normal boot command line.
    pub slot_b: String,
    /// Recovery boot command line shared by both recovery UKIs.
    pub recovery: String,
}

/// Release signer roles used by the image finalizer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSignerRolesV1 {
    /// Authenticode and recovery-manifest signing role.
    pub secure_boot: String,
    /// Kernel-module signing role.
    pub module: String,
    /// TPM PCR-policy signing role.
    pub pcr: String,
}

/// Stable public SBAT component identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SbatPolicyV1 {
    /// Revocable component name.
    pub component: String,
    /// Human-readable vendor identity.
    pub vendor: String,
    /// Vendor package identity.
    pub package: String,
    /// Public security/update information URL.
    pub url: String,
}

/// Deterministic GPT and EFI layout needed for final-byte construction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageLayoutV1 {
    /// Logical sector size used by the GPT image.
    pub sector_size: u64,
    /// Partition alignment in logical sectors.
    pub alignment_sectors: u64,
    /// First ESP sector.
    pub esp_start_sector: u64,
    /// Fixed ESP capacity in MiB.
    pub esp_size_mib: u64,
    /// Fixed capacity of each immutable root slot in MiB.
    pub root_partition_mib: u64,
    /// Fixed capacity of each dm-verity slot in MiB.
    pub verity_partition_mib: u64,
    /// Closed root filesystem format.
    pub root_filesystem_type: String,
    /// Deterministic immutable-root filesystem UUID.
    pub root_filesystem_uuid: String,
    /// Immutable-root filesystem label.
    pub root_filesystem_label: String,
    /// Zstandard compression level used when rebuilding EROFS.
    pub erofs_compression_level: u8,
    /// Deterministic dm-verity superblock UUID.
    pub verity_uuid: String,
    /// Deterministic lowercase hexadecimal dm-verity salt.
    pub verity_salt: String,
    /// Additional ESP headroom beyond the transactional calculation.
    pub esp_extra_free_mib: u64,
    /// Deterministic GPT disk GUID.
    pub disk_guid: String,
    /// Architecture-specific GPT partition type GUIDs.
    pub partition_type_guids: PartitionTypeGuidsV1,
    /// Deterministic unique partition GUIDs.
    pub partition_guids: PartitionGuidsV1,
    /// Deterministic FAT volume id as eight uppercase hexadecimal digits.
    pub fat_volume_id: String,
    /// Architecture-specific final EFI filenames.
    pub efi_filenames: EfiFilenamesV1,
}

/// GPT partition type identities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionTypeGuidsV1 {
    /// EFI System Partition type GUID.
    pub esp: String,
    /// Discoverable Partitions Specification root type GUID.
    pub root: String,
    /// Discoverable Partitions Specification verity type GUID.
    pub verity: String,
}

/// GPT unique partition identities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionGuidsV1 {
    /// ESP partition GUID.
    pub esp: String,
    /// Slot-A root partition GUID.
    pub root_a: String,
    /// Slot-A verity partition GUID.
    pub root_a_hash: String,
    /// Slot-B root partition GUID.
    pub root_b: String,
    /// Slot-B verity partition GUID.
    pub root_b_hash: String,
}

/// EFI artifact filenames installed into the ESP.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EfiFilenamesV1 {
    /// Removable-media fallback bootloader filename.
    pub fallback: String,
    /// Architecture-specific systemd-boot filename.
    pub systemd_boot: String,
    /// Boot-counted normal UKI filename.
    pub normal_uki: String,
}

/// Artifact ceilings enforced during finalization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageBudgetsV1 {
    /// Maximum rebuilt immutable root size in MiB.
    pub root_mib: u64,
    /// Maximum normal or recovery initrd size in MiB.
    pub initrd_mib: u64,
    /// Maximum finalized UKI size in MiB.
    pub uki_mib: u64,
    /// Maximum size of the compressed raw disk image in MiB.
    pub download_mib: u64,
    /// Maximum size of each converted disk image in MiB.
    ///
    /// Older assemblies omit this field and use the raw image limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub converted_download_mib: Option<u64>,
    /// Maximum size of the compressed recovery archive in MiB.
    ///
    /// Older assemblies omit this field and use the raw image limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_bundle_mib: Option<u64>,
}

impl ImageBudgetsV1 {
    /// Returns the converted-format limit, using the raw limit for older assemblies.
    pub fn converted_download_limit_mib(&self) -> u64 {
        self.converted_download_mib.unwrap_or(self.download_mib)
    }

    /// Returns the recovery-archive limit, using the raw limit for older assemblies.
    pub fn recovery_bundle_limit_mib(&self) -> u64 {
        self.recovery_bundle_mib.unwrap_or(self.download_mib)
    }
}

impl UnsignedImageAssemblyV1 {
    /// Validates the complete unsigned finalization boundary.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong schema or platform, malformed identity,
    /// missing/duplicate/reordered input kinds, invalid paths or byte facts,
    /// or an unpinned/non-store assembly tool.
    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.schema_version.as_str(),
            UNSIGNED_IMAGE_ASSEMBLY_V1 | UNSIGNED_IMAGE_ASSEMBLY_V3
        ) || !self.platform.supports_images()
        {
            bail!("unsigned image assembly requires a supported schema and a Linux platform");
        }
        for (value, label) in [
            (&self.release_id, "release id"),
            (&self.system_variant, "system variant"),
            (&self.kernel_release, "kernel release"),
        ] {
            require_identifier(value, label)?;
        }
        self.layout.validate()?;

        let required_budgets = [
            self.budgets.root_mib,
            self.budgets.initrd_mib,
            self.budgets.uki_mib,
            self.budgets.download_mib,
        ];
        if required_budgets.contains(&0)
            || self.budgets.converted_download_mib == Some(0)
            || self.budgets.recovery_bundle_mib == Some(0)
        {
            bail!("image artifact budgets must be nonzero");
        }
        if self.version.is_empty() || self.recovery_abi == 0 || self.sbat_generation == 0 {
            bail!("unsigned image assembly has an invalid version or monotonic generation");
        }
        self.sbat.validate()?;
        for (value, label) in [
            (&self.command_lines.slot_a, "slot-A command line"),
            (&self.command_lines.slot_b, "slot-B command line"),
            (&self.command_lines.recovery, "recovery command line"),
            (&self.signer_roles.secure_boot, "Secure Boot signer role"),
            (&self.signer_roles.module, "module signer role"),
            (&self.signer_roles.pcr, "PCR signer role"),
        ] {
            if value.is_empty() {
                bail!("unsigned image assembly has an empty {label}");
            }
        }
        if self.files.is_empty()
            || self.files.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || self.tools.is_empty()
            || self.tools.windows(2).any(|pair| pair[0].id >= pair[1].id)
        {
            bail!("assembly files and tools must be nonempty, unique, and sorted");
        }
        let mut paths = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for file in &self.files {
            require_identifier(&file.id, "assembly file id")?;
            if file.size_bytes == 0 || !paths.insert(file.path.as_str()) || !kinds.insert(file.kind)
            {
                bail!("assembly contains an empty or duplicate file or kind");
            }
        }
        for required in [
            AssemblyFileKind::Kernel,
            AssemblyFileKind::Initrd,
            AssemblyFileKind::RootFilesystem,
            AssemblyFileKind::VerityTree,
            AssemblyFileKind::VerityRootHash,
            AssemblyFileKind::Bootloader,
            AssemblyFileKind::UkiStub,
            AssemblyFileKind::OsRelease,
            AssemblyFileKind::RecoveryInitrdA,
            AssemblyFileKind::RecoveryInitrdB,
            AssemblyFileKind::RecoveryOsReleaseA,
            AssemblyFileKind::RecoveryOsReleaseB,
            AssemblyFileKind::SecureBootCertificate,
            AssemblyFileKind::ModuleCertificate,
            AssemblyFileKind::PcrPublicKey,
            AssemblyFileKind::FirmwareEnrollment,
        ] {
            if !kinds.contains(&required) {
                bail!("unsigned image assembly lacks required {required:?} input");
            }
        }
        let has_resolved_kernel_config = self.schema_version != UNSIGNED_IMAGE_ASSEMBLY_V1;
        if kinds.contains(&AssemblyFileKind::KernelConfig) != has_resolved_kernel_config {
            bail!("resolved kernel configuration requires the v3 assembly schema");
        }
        self.validate_initrd_contract(&kinds)?;
        self.validate_native_deployments(&kinds)?;
        for tool in &self.tools {
            require_identifier(&tool.id, "assembly tool id")?;
            require_store_executable_path(&tool.executable).with_context(|| {
                format!("assembly tool {} executable {}", tool.id, tool.executable)
            })?;
            if !(tool.owner_nar_hash.starts_with("sha256:")
                || tool.owner_nar_hash.starts_with("sha256-"))
            {
                bail!("assembly tool lacks a pinned owner NAR hash");
            }
            for (name, value) in &tool.environment {
                match name.as_str() {
                    "LD_LIBRARY_PATH" => {
                        if value.split(':').any(|path| {
                            !path.starts_with("/nix/store/")
                                || path.contains('\n')
                                || path.contains('\0')
                        }) {
                            bail!("assembly tool LD_LIBRARY_PATH must contain only store paths");
                        }
                    }
                    "MTOOLS_SKIP_CHECK" if value == "1" => {}
                    _ => bail!("assembly tool requests an unsupported environment setting"),
                }
            }
        }
        self.validate_input_budgets()?;
        Ok(())
    }

    fn validate_initrd_contract(&self, kinds: &BTreeSet<AssemblyFileKind>) -> Result<()> {
        let requires_contract = self.schema_version == UNSIGNED_IMAGE_ASSEMBLY_V3;
        if kinds.contains(&AssemblyFileKind::InitrdContract) != requires_contract
            || self.initrd_contract.is_some() != requires_contract
        {
            bail!("initrd stage contract requires the v3 assembly schema");
        }
        let Some(contract) = &self.initrd_contract else {
            return Ok(());
        };
        contract.validate()?;
        if contract.platform != self.platform || contract.kernel_release != self.kernel_release {
            bail!("initrd stage contract target or kernel differs from its image assembly");
        }

        let initrd = self
            .files
            .iter()
            .find(|file| file.kind == AssemblyFileKind::Initrd)
            .ok_or_else(|| anyhow::anyhow!("v3 assembly lacks its normal initrd"))?;
        if contract.artifact.size_bytes != initrd.size_bytes
            || contract.artifact.sha256 != initrd.sha256
        {
            bail!("initrd stage contract does not bind the captured initrd bytes");
        }

        let contract_file = self
            .files
            .iter()
            .find(|file| file.kind == AssemblyFileKind::InitrdContract)
            .ok_or_else(|| anyhow::anyhow!("v3 assembly lacks its initrd contract file"))?;
        let contract_bytes = canonical::to_vec(contract)?;
        if contract_file.size_bytes != u64::try_from(contract_bytes.len())?
            || contract_file.sha256 != Sha256Digest::of_bytes(&contract_bytes)
        {
            bail!("captured initrd contract file differs from the assembly contract");
        }
        Ok(())
    }

    fn validate_native_deployments(&self, kinds: &BTreeSet<AssemblyFileKind>) -> Result<()> {
        let requires_contracts = self.schema_version == UNSIGNED_IMAGE_ASSEMBLY_V3;
        for stage in ["initrd", "host"] {
            for (kind, _) in native_deployment_files(stage) {
                if kinds.contains(&kind) != requires_contracts {
                    bail!("native deployment inputs require the current assembly schema");
                }
            }
        }
        Ok(())
    }

    fn validate_input_budgets(&self) -> Result<()> {
        let mebibytes = |value: u64| {
            value
                .checked_mul(1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("image budget overflows bytes"))
        };
        for file in &self.files {
            let maximum = match file.kind {
                AssemblyFileKind::RootFilesystem => Some(mebibytes(self.budgets.root_mib)?),
                AssemblyFileKind::Initrd
                | AssemblyFileKind::RecoveryInitrdA
                | AssemblyFileKind::RecoveryInitrdB => Some(mebibytes(self.budgets.initrd_mib)?),
                AssemblyFileKind::VerityTree => Some(mebibytes(self.layout.verity_partition_mib)?),
                _ => None,
            };
            if maximum.is_some_and(|maximum| file.size_bytes > maximum) {
                bail!(
                    "unsigned image input {} exceeds its release budget",
                    file.id
                );
            }
        }
        Ok(())
    }
}

impl SbatPolicyV1 {
    fn validate(&self) -> Result<()> {
        require_identifier(&self.component, "SBAT component")?;
        require_identifier(&self.package, "SBAT package")?;
        for value in [&self.vendor, &self.url] {
            if value.is_empty() || value.contains([',', '\n', '\r', '\0']) {
                bail!("SBAT fields must be nonempty single CSV fields");
            }
        }
        if !self.url.starts_with("https://") {
            bail!("SBAT URL must use HTTPS");
        }
        Ok(())
    }
}

impl ImageLayoutV1 {
    fn validate(&self) -> Result<()> {
        if self.sector_size != 512
            || self.alignment_sectors == 0
            || self.esp_start_sector != self.alignment_sectors
            || self.esp_size_mib < 128
            || self.root_partition_mib == 0
            || self.verity_partition_mib == 0
            || self.root_filesystem_type != "erofs"
            || self.erofs_compression_level == 0
            || self.erofs_compression_level > 22
        {
            bail!("image layout violates the production geometry contract");
        }
        require_identifier(&self.root_filesystem_label, "root filesystem label")?;
        for guid in [
            &self.root_filesystem_uuid,
            &self.verity_uuid,
            &self.disk_guid,
            &self.partition_type_guids.esp,
            &self.partition_type_guids.root,
            &self.partition_type_guids.verity,
            &self.partition_guids.esp,
            &self.partition_guids.root_a,
            &self.partition_guids.root_a_hash,
            &self.partition_guids.root_b,
            &self.partition_guids.root_b_hash,
        ] {
            require_guid(guid)?;
        }
        if self.fat_volume_id.len() != 8
            || !self
                .fat_volume_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        {
            bail!("FAT volume id must be eight uppercase hexadecimal digits");
        }
        if self.verity_salt.len() != 64
            || !self
                .verity_salt
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            bail!("dm-verity salt must be 64 lowercase hexadecimal digits");
        }
        for filename in [
            &self.efi_filenames.fallback,
            &self.efi_filenames.systemd_boot,
            &self.efi_filenames.normal_uki,
        ] {
            if filename.is_empty()
                || filename.contains('/')
                || filename.contains('\\')
                || filename == "."
                || filename == ".."
            {
                bail!("EFI filename is not one safe path component");
            }
        }
        Ok(())
    }
}

fn require_guid(value: &str) -> Result<()> {
    // UEFI and Discoverable Partitions Specification GUIDs commonly use
    // uppercase ASCII hex (for example C12A7328-F81F-11D2-BA4B-00A0C93EC93B),
    // so both cases are intentionally accepted here.
    if value.len() != 36
        || value.as_bytes().get(8) != Some(&b'-')
        || value.as_bytes().get(13) != Some(&b'-')
        || value.as_bytes().get(18) != Some(&b'-')
        || value.as_bytes().get(23) != Some(&b'-')
        || !value
            .bytes()
            .filter(|byte| *byte != b'-')
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("image layout contains a malformed GUID");
    }
    Ok(())
}

fn require_store_executable_path(value: &str) -> Result<()> {
    let Some(store_relative) = value.strip_prefix("/nix/store/") else {
        bail!("executable path must begin with /nix/store/");
    };
    let Some((owner, executable_relative)) = store_relative.split_once('/') else {
        bail!("executable path must name a file below its store output");
    };
    require_store_path(&format!("/nix/store/{owner}"), false)?;

    if executable_relative.is_empty()
        || executable_relative.len() > 4096
        || executable_relative.ends_with('/')
        || executable_relative.contains("//")
        || executable_relative.contains('\\')
        || executable_relative.chars().any(char::is_control)
        || executable_relative
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
    {
        bail!("executable path below its store output must be normalized");
    }

    let mut components = executable_relative.split('/');
    let directory = components.next();
    if !matches!(directory, Some("bin" | "sbin" | "lib")) || components.next().is_none() {
        bail!("executable path must be below bin, sbin, or lib in its store output");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ImageBudgetsV1, require_store_executable_path};

    const STORE_HASH: &str = "00000000000000000000000000000000";

    #[test]
    fn accepts_actual_assembly_tool_store_layouts() {
        for executable in [
            format!("/nix/store/{STORE_HASH}-cryptsetup/sbin/veritysetup"),
            format!("/nix/store/{STORE_HASH}-util-linux/sbin/sfdisk"),
            format!("/nix/store/{STORE_HASH}-dosfstools/sbin/mkfs.vfat"),
            format!("/nix/store/{STORE_HASH}-systemd/lib/systemd/systemd-measure"),
            format!("/nix/store/{STORE_HASH}-systemd/bin/ukify"),
        ] {
            assert!(
                require_store_executable_path(&executable).is_ok(),
                "rejected producer executable {executable}"
            );
        }
    }

    #[test]
    fn rejects_unanchored_and_malformed_assembly_tool_paths() {
        for executable in [
            format!("/tmp/{STORE_HASH}-dosfstools/sbin/mkfs.vfat"),
            format!("/nix/store/short-dosfstools/sbin/mkfs.vfat"),
            format!("/nix/store/{STORE_HASH}-dosfstools"),
            format!("/nix/store/{STORE_HASH}-dosfstools/sbin"),
            format!("/nix/store/{STORE_HASH}-dosfstools/share/bin/mkfs.vfat"),
            format!("/nix/store/{STORE_HASH}-dosfstools/sbin/../bin/mkfs.vfat"),
            format!("/nix/store/{STORE_HASH}-dosfstools/sbin//mkfs.vfat"),
        ] {
            assert!(
                require_store_executable_path(&executable).is_err(),
                "accepted malformed executable {executable}"
            );
        }
    }

    #[test]
    fn download_budgets_preserve_existing_assembly_limits() {
        let old = r#"{"root_mib":640,"initrd_mib":132,"uki_mib":160,"download_mib":768}"#;
        let existing: ImageBudgetsV1 = serde_json::from_str(old).unwrap();
        assert_eq!(existing.converted_download_limit_mib(), 768);
        assert_eq!(existing.recovery_bundle_limit_mib(), 768);
        let serialized = serde_json::to_value(&existing).unwrap();
        assert!(serialized.get("converted_download_mib").is_none());
        assert!(serialized.get("recovery_bundle_mib").is_none());

        let updated = r#"{"root_mib":640,"initrd_mib":132,"uki_mib":160,"download_mib":768,"converted_download_mib":896,"recovery_bundle_mib":1024}"#;
        let current: ImageBudgetsV1 = serde_json::from_str(updated).unwrap();
        assert_eq!(current.converted_download_limit_mib(), 896);
        assert_eq!(current.recovery_bundle_limit_mib(), 1024);
    }
}

/// Enumerates the complete captured native document set for one image stage.
pub(crate) fn native_deployment_files(stage: &str) -> Vec<(AssemblyFileKind, &'static str)> {
    use AssemblyFileKind::*;
    match stage {
        "initrd" => vec![
            (InitrdTransaction, "transaction.json"),
            (InitrdPackages, "packages.json"),
            (InitrdAdmission, "admission.json"),
            (InitrdAdmissionDigest, "admission-sha256"),
            (InitrdEvaluation, "evaluation.json"),
        ],
        "host" => vec![
            (HostTransaction, "transaction.json"),
            (HostPackages, "packages.json"),
            (HostAdmission, "admission.json"),
            (HostAdmissionDigest, "admission-sha256"),
            (HostEvaluation, "evaluation.json"),
            (HostInstalled, "installed.json"),
        ],
        _ => Vec::new(),
    }
}
