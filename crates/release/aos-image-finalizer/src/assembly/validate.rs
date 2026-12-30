//! Fail-closed validation for unsigned image assembly manifests, layouts, and tool pins.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use aos_release_format::artifact::{require_identifier, require_store_path};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;

use super::schema::{
    AssemblyFileKind, ImageLayoutV1, SbatPolicyV1, UNSIGNED_IMAGE_ASSEMBLY_V1,
    UNSIGNED_IMAGE_ASSEMBLY_V3, UnsignedImageAssemblyV1, native_deployment_files,
};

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
        self.validate_tools()?;
        self.validate_input_budgets()?;
        Ok(())
    }

    fn validate_tools(&self) -> Result<()> {
        for tool in &self.tools {
            validate_tool_spec(&tool.id, &tool.executable, &tool.environment)?;
            if !(tool.owner_nar_hash.starts_with("sha256:")
                || tool.owner_nar_hash.starts_with("sha256-"))
            {
                bail!("assembly tool lacks a pinned owner NAR hash");
            }
        }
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
    pub(crate) fn validate(&self) -> Result<()> {
        require_identifier(&self.component, "SBAT component")?;
        require_identifier(&self.package, "SBAT package")?;
        for value in [&self.vendor, &self.url] {
            if value.is_empty() || value.contains([',', '\n', '\r', '\0']) {
                bail!("SBAT fields must be nonempty single CSV fields");
            }
        }
        if !aos_core::net::has_scheme_ascii_case(&self.url, "https") {
            bail!("SBAT URL must use HTTPS");
        }
        Ok(())
    }
}

impl ImageLayoutV1 {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.sector_size != 512
            || self.alignment_sectors == 0
            || self.esp_start_sector != self.alignment_sectors
            || self.esp_size_mib < 128
            || self.root_partition_mib == 0
            || self.verity_partition_mib == 0
            || self.root_filesystem_type != "erofs"
            || self.erofs_compression_level == 0
            || self.erofs_compression_level > 22
            || self.loader_timeout_seconds > 600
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

/// Validates an assembly tool identifier, executable store path, and environment bindings.
pub(crate) fn validate_tool_spec(
    id: &str,
    executable: &str,
    environment: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    require_identifier(id, "assembly tool id")?;
    require_store_executable_path(executable)
        .with_context(|| format!("assembly tool {id} executable {executable}"))?;
    for (name, value) in environment {
        match name.as_str() {
            "LD_LIBRARY_PATH" => {
                if value.split(':').any(|path| {
                    !path.starts_with("/nix/store/") || path.contains('\n') || path.contains('\0')
                }) {
                    bail!("assembly tool LD_LIBRARY_PATH must contain only store paths");
                }
            }
            "MTOOLS_SKIP_CHECK" if value == "1" => {}
            _ => bail!("assembly tool requests an unsupported environment setting"),
        }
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
    use super::super::ImageBudgetsV1;
    use super::require_store_executable_path;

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
