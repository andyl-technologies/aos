//! Unit tests for UKI SBAT combination, PE architecture verification, and section bounds.

use std::fs;

use anyhow::Result;
use aos_release_format::platform::Platform;

use super::build::{mebibytes, pe_machine, require_bounded_file};
use super::sbat::combine_sbat_sections;
use super::verify::verify_pe_machine;

#[test]
fn machine_values_cover_only_linux_image_targets() {
    assert!(matches!(pe_machine(Platform::X86_64Linux), Ok("8664")));
    assert!(matches!(pe_machine(Platform::Aarch64Linux), Ok("aa64")));
    assert!(pe_machine(Platform::Aarch64Darwin).is_err());
}

#[test]
fn combined_sbat_retains_stub_rows_and_one_header() {
    let stub = b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\n\0\0";
    let aos = b"sbat,1,SBAT Version\naos,1,Andyl\n";

    let combined = combine_sbat_sections(stub, aos).unwrap();

    assert_eq!(
        combined.as_slice(),
        b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\naos,1,Andyl\n".as_slice()
    );
}

#[test]
fn combined_sbat_rejects_changed_header_and_missing_aos_row() {
    let stub = b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\n";

    assert!(combine_sbat_sections(stub, b"sbat,2,SBAT Version\naos,1,Andyl\n").is_err());
    assert!(combine_sbat_sections(stub, b"sbat,1,SBAT Version\n").is_err());
    assert!(combine_sbat_sections(b"\0\0\0", b"sbat,1,SBAT Version\naos,1,Andyl\n").is_err());
    assert!(combine_sbat_sections(b"sbat,1\0bad\n", b"sbat,1\naos,1\n").is_err());
    assert!(combine_sbat_sections(stub, b"sbat,1,SBAT Version\naos,1,Andyl").is_err());
}

fn build_synthetic_pe(machine: u16, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let coff_size: usize = 24;
    let section_table_offset = pe_offset + coff_size;
    let data_start = (section_table_offset + sections.len() * 40).div_ceil(0x200) * 0x200;

    let mut image = vec![0_u8; data_start];
    image[0..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    image[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    image[pe_offset + 4..pe_offset + 6].copy_from_slice(&machine.to_le_bytes());
    image[pe_offset + 6..pe_offset + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());

    let mut cursor = data_start;
    for (index, (name, payload)) in sections.iter().enumerate() {
        let entry = section_table_offset + index * 40;
        let raw_name = name.as_bytes();
        let copy_len = raw_name.len().min(8);
        image[entry..entry + copy_len].copy_from_slice(&raw_name[..copy_len]);

        let raw_size = payload.len().max(1).div_ceil(0x200) * 0x200;
        image[entry + 8..entry + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        image[entry + 16..entry + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        image[entry + 20..entry + 24].copy_from_slice(&(cursor as u32).to_le_bytes());

        image.resize(cursor + raw_size, 0);
        image[cursor..cursor + payload.len()].copy_from_slice(payload);
        cursor += raw_size;
    }
    image
}

#[test]
fn verify_pe_machine_checks_dos_pe_headers_and_architecture() -> Result<()> {
    let dir = tempfile::tempdir()?;

    let x86 = dir.path().join("x86.efi");
    fs::write(&x86, build_synthetic_pe(0x8664, &[(".cmdline", b"ok")]))?;
    verify_pe_machine(&x86, "8664")?;
    assert!(verify_pe_machine(&x86, "aa64").is_err());

    let arm = dir.path().join("arm.efi");
    fs::write(&arm, build_synthetic_pe(0xaa64, &[(".cmdline", b"ok")]))?;
    verify_pe_machine(&arm, "aa64")?;
    assert!(verify_pe_machine(&arm, "8664").is_err());

    let bad_dos = dir.path().join("bad-dos.efi");
    fs::write(&bad_dos, vec![0_u8; 256])?;
    assert!(verify_pe_machine(&bad_dos, "8664").is_err());

    let mut bad_pe = build_synthetic_pe(0x8664, &[]);
    bad_pe[0x80..0x84].copy_from_slice(b"NOPE");
    let bad_pe_path = dir.path().join("bad-pe.efi");
    fs::write(&bad_pe_path, bad_pe)?;
    assert!(verify_pe_machine(&bad_pe_path, "8664").is_err());
    Ok(())
}

#[test]
fn pe_section_extraction_and_budget_checks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let payload = b"root=/dev/mapper/root\0\0";
    let pe_bytes = build_synthetic_pe(
        0x8664,
        &[
            (".linux", b"kernel-bytes"),
            (".cmdline", payload),
            (".osrel", b"VERSION=\"2026.08\"\n"),
        ],
    );
    let uki = dir.path().join("test.efi");
    fs::write(&uki, &pe_bytes)?;

    // Verify aligned PE section extraction preserves exact bytes and rejects missing sections.
    let extracted = dir.path().join("cmdline.out");
    aos_boot_identity::pe::copy_section(&uki, "cmdline", &extracted)?;
    assert_eq!(fs::read(&extracted)?, payload);

    let absent = dir.path().join("pcrsig.out");
    aos_boot_identity::pe::copy_section(&uki, "pcrsig", &absent)?;
    assert_eq!(absent.metadata()?.len(), 0);

    // Budget helpers enforce bounds and arithmetic overflow checks.
    assert_eq!(
        require_bounded_file(&uki, pe_bytes.len() as u64)?,
        pe_bytes.len() as u64
    );
    assert!(require_bounded_file(&uki, (pe_bytes.len() - 1) as u64).is_err());
    let empty = dir.path().join("empty.efi");
    fs::write(&empty, b"")?;
    assert!(require_bounded_file(&empty, 1024).is_err());

    assert_eq!(mebibytes(2)?, 2 * 1024 * 1024);
    assert!(mebibytes(u64::MAX).is_err());
    Ok(())
}
