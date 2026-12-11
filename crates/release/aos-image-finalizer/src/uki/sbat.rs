//! SBAT policy generation and UKI stub section combination.
//!
//! Renders the canonical AOS SBAT CSV row from the unsigned image assembly and
//! combines it with the UKI stub's `.sbat` section without duplicating headers.

use anyhow::{Context as _, Result, bail};

use crate::assembly::UnsignedImageAssemblyV1;

pub(super) fn sbat_policy(assembly: &UnsignedImageAssemblyV1) -> Result<String> {
    assembly.validate()?;
    Ok(format!(
        "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n{},{},{},{},{},{}\n",
        assembly.sbat.component,
        assembly.sbat_generation,
        assembly.sbat.vendor,
        assembly.sbat.package,
        assembly.version,
        assembly.sbat.url,
    ))
}

pub(super) fn combine_sbat_sections(stub_section: &[u8], aos_policy: &[u8]) -> Result<Vec<u8>> {
    let stub_length = stub_section
        .iter()
        .rposition(|byte| *byte != 0)
        .map(|index| index + 1)
        .context("UKI stub has no SBAT section content")?;
    let stub = &stub_section[..stub_length];
    if stub.contains(&0) || !stub.ends_with(b"\n") {
        bail!("UKI stub SBAT section is malformed");
    }
    if aos_policy.contains(&0) || !aos_policy.ends_with(b"\n") {
        bail!("AOS SBAT policy is malformed");
    }

    let stub_header_end = stub
        .iter()
        .position(|byte| *byte == b'\n')
        .context("UKI stub SBAT section has no header")?;
    let policy_header_end = aos_policy
        .iter()
        .position(|byte| *byte == b'\n')
        .context("AOS SBAT policy has no header")?;
    if stub[..=stub_header_end] != aos_policy[..=policy_header_end] {
        bail!("UKI stub and AOS SBAT headers differ");
    }

    let policy_rows = &aos_policy[policy_header_end + 1..];
    if policy_rows.is_empty() {
        bail!("AOS SBAT policy has no component row");
    }

    // ukify keeps the stub rows and appends the AOS row without a second header.
    let mut combined = stub.to_vec();
    combined.extend_from_slice(policy_rows);
    Ok(combined)
}
