//! Schema types and constants for unsigned image assembly contracts.

use std::collections::BTreeMap;

use aos_release_format::artifact::BundlePath;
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
    /// Seconds `systemd-boot` waits before booting the default UKI entry.
    #[serde(default = "default_loader_timeout_seconds")]
    pub loader_timeout_seconds: u32,
    /// Architecture-specific final EFI filenames.
    pub efi_filenames: EfiFilenamesV1,
}

const fn default_loader_timeout_seconds() -> u32 {
    3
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
