//! Unit tests for offline slot verification, ESP UKI discovery, and PE section extraction.

use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aos_boot_identity::BootSlot;

use super::esp::{MAX_NORMAL_UKIS, bounded_file, extract_text_section, matching_ukis_in};
use super::{
    ManifestSlot, VerificationError, VerifiedSlot, release_version, verify_slot_boundaries,
};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aos-recovery-verify-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Builds a minimal valid PE/COFF binary containing the named sections.
fn build_synthetic_pe(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let coff_size: usize = 24;
    let section_table_offset = pe_offset + coff_size;
    let data_start = (section_table_offset + sections.len() * 40).div_ceil(0x200) * 0x200;

    let mut image = vec![0_u8; data_start];
    image[0..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    image[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    image[pe_offset + 4..pe_offset + 6].copy_from_slice(&0x8664_u16.to_le_bytes());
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

fn valid_cmdline(slot: BootSlot, root_hash: &str) -> String {
    let (data, hash) = match slot {
        BootSlot::A => (
            "/dev/disk/by-partlabel/root-a",
            "/dev/disk/by-partlabel/root-a-hash",
        ),
        BootSlot::B => (
            "/dev/disk/by-partlabel/root-b",
            "/dev/disk/by-partlabel/root-b-hash",
        ),
    };
    format!(
        "root=/dev/mapper/root roothash={root_hash} systemd.verity=yes \
         systemd.verity_root_data={data} systemd.verity_root_hash={hash} rd.luks=0"
    )
}

#[test]
fn accepts_one_canonical_signed_release_version() {
    let version = release_version("NAME=\"AOS\"\nVERSION=\"2026.08\"\n");
    assert!(matches!(version.as_deref(), Ok("2026.08")));
}

#[test]
fn rejects_missing_duplicate_or_unquoted_release_versions() {
    assert!(release_version("NAME=\"AOS\"\n").is_err());
    assert!(release_version("VERSION=2026.08\n").is_err());
    assert!(release_version("VERSION=\"a\"\nVERSION=\"b\"\n").is_err());
}

#[test]
fn bounded_file_enforces_regular_nonempty_size_bounds() -> io::Result<()> {
    let dir = ScratchDir::new("bounded")?;
    let exact = dir.path().join("exact.bin");
    fs::write(&exact, b"1234")?;
    assert!(bounded_file(&exact, 4).is_ok());
    assert!(matches!(
        bounded_file(&exact, 3),
        Err(VerificationError::Helper(_))
    ));

    let empty = dir.path().join("empty.bin");
    fs::write(&empty, b"")?;
    assert!(matches!(
        bounded_file(&empty, 16),
        Err(VerificationError::Helper(_))
    ));

    let link = dir.path().join("link.bin");
    symlink(&exact, &link)?;
    assert!(matches!(
        bounded_file(&link, 16),
        Err(VerificationError::Helper(_))
    ));

    assert!(matches!(
        bounded_file(dir.path(), 16),
        Err(VerificationError::Helper(_))
    ));
    assert!(matches!(
        bounded_file(dir.path().join("missing.bin"), 16),
        Err(VerificationError::Io(_))
    ));
    Ok(())
}

#[test]
fn matching_ukis_filters_matches_and_enforces_entry_cap() -> io::Result<()> {
    let dir = ScratchDir::new("ukis")?;
    let target = dir.path().join("aos-2026.08.efi");
    let other = dir.path().join("other.efi");
    let ignored = dir.path().join("readme.txt");
    let linked = dir.path().join("alias.efi");
    fs::write(&target, b"target-uki")?;
    fs::write(&other, b"other-uki")?;
    fs::write(&ignored, b"not-an-efi")?;
    symlink(&target, &linked)?;

    let expected_hash = "aa".repeat(32);
    let found = matching_ukis_in(dir.path(), &expected_hash, |path| {
        let bytes = fs::read(path)?;
        if bytes == b"target-uki" {
            Ok(expected_hash.clone())
        } else {
            Ok("bb".repeat(32))
        }
    });
    assert!(matches!(found.as_deref(), Ok([single]) if single == &fs::canonicalize(&target)?));

    // Exceeding MAX_NORMAL_UKIS fails closed.
    let overflow = ScratchDir::new("ukis-overflow")?;
    for i in 0..=MAX_NORMAL_UKIS {
        fs::write(overflow.path().join(format!("entry-{i:03}.efi")), b"x")?;
    }
    assert!(matches!(
        matching_ukis_in(overflow.path(), &expected_hash, |_| Ok("bb".repeat(32))),
        Err(VerificationError::Helper(_))
    ));
    Ok(())
}

#[test]
fn extract_text_section_handles_nul_padding_interior_nul_and_utf8() -> io::Result<()> {
    let dir = ScratchDir::new("section")?;

    // Trailing NUL bytes are stripped from valid PE sections.
    let valid_uki = dir.path().join("valid.efi");
    fs::write(
        &valid_uki,
        build_synthetic_pe(&[(".cmdline", b"root=/dev/mapper/root\0\0\0")]),
    )?;
    let cmdline = extract_text_section(&valid_uki, "cmdline");
    assert!(matches!(cmdline.as_deref(), Ok("root=/dev/mapper/root")));

    let bad_nul_uki = dir.path().join("badnul.efi");
    fs::write(
        &bad_nul_uki,
        build_synthetic_pe(&[(".cmdline", b"abc\0def")]),
    )?;
    assert!(matches!(
        extract_text_section(&bad_nul_uki, "cmdline"),
        Err(VerificationError::Helper(_))
    ));

    let bad_utf8_uki = dir.path().join("badutf8.efi");
    fs::write(
        &bad_utf8_uki,
        build_synthetic_pe(&[(".osrel", &[0xff, 0xfe])]),
    )?;
    assert!(matches!(
        extract_text_section(&bad_utf8_uki, "osrel"),
        Err(VerificationError::Helper(_))
    ));

    // Oversized section exceeding MAX_IDENTITY_TEXT_BYTES is rejected.
    let oversized_payload =
        vec![b'a'; (aos_boot_identity::pe::MAX_IDENTITY_TEXT_BYTES + 1) as usize];
    let oversized_uki = dir.path().join("oversized.efi");
    fs::write(
        &oversized_uki,
        build_synthetic_pe(&[(".cmdline", &oversized_payload)]),
    )?;
    assert!(matches!(
        extract_text_section(&oversized_uki, "cmdline"),
        Err(VerificationError::Helper(_))
    ));
    Ok(())
}

#[test]
fn verify_slot_boundaries_enforces_every_security_gate() -> io::Result<()> {
    let dir = ScratchDir::new("slot")?;

    let root_hash = "0123456789abcdef".repeat(4);
    let cmdline_a = valid_cmdline(BootSlot::A, &root_hash);
    let osrel = "NAME=\"AOS\"\nVERSION=\"2026.08\"\n";
    let uki_path = dir.path().join("aos-2026.08+3-0.efi");
    fs::write(
        &uki_path,
        build_synthetic_pe(&[
            (".cmdline", cmdline_a.as_bytes()),
            (".osrel", osrel.as_bytes()),
        ]),
    )?;

    let manifest = ManifestSlot {
        release: "2026.08".to_owned(),
        root_hash: root_hash.clone(),
        uki_sha256: "cc".repeat(32),
    };
    let extract = extract_text_section;

    // Happy path succeeds and detects sd-boot counted entry suffix `+`.
    let verified = verify_slot_boundaries(
        BootSlot::A,
        &manifest,
        std::slice::from_ref(&uki_path),
        |_| Ok(()),
        extract,
        |_| Ok(()),
    );
    assert!(matches!(
        verified,
        Ok(VerifiedSlot {
            slot: BootSlot::A,
            counted: true,
            ref entry_id,
            ref release,
        }) if entry_id == "aos-2026.08+3-0.efi" && release == "2026.08"
    ));

    // Missing or duplicate UKI candidate fails with UkiMatch.
    assert!(matches!(
        verify_slot_boundaries(BootSlot::A, &manifest, &[], |_| Ok(()), extract, |_| Ok(())),
        Err(VerificationError::UkiMatch { count: 0 })
    ));
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::A,
            &manifest,
            &[uki_path.clone(), uki_path.clone()],
            |_| Ok(()),
            extract,
            |_| Ok(()),
        ),
        Err(VerificationError::UkiMatch { count: 2 })
    ));

    // Signature failure stops before section extraction.
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::A,
            &manifest,
            std::slice::from_ref(&uki_path),
            |_| Err(VerificationError::UkiSignature),
            extract,
            |_| Ok(()),
        ),
        Err(VerificationError::UkiSignature)
    ));

    // Opposite slot in UKI cmdline fails with SlotMismatch.
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::B,
            &manifest,
            std::slice::from_ref(&uki_path),
            |_| Ok(()),
            extract,
            |_| Ok(()),
        ),
        Err(VerificationError::SlotMismatch)
    ));

    // Root hash disagreement fails with RootHashMismatch.
    let wrong_hash_manifest = ManifestSlot {
        release: "2026.08".to_owned(),
        root_hash: "fedcba9876543210".repeat(4),
        uki_sha256: "cc".repeat(32),
    };
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::A,
            &wrong_hash_manifest,
            std::slice::from_ref(&uki_path),
            |_| Ok(()),
            extract,
            |_| Ok(()),
        ),
        Err(VerificationError::RootHashMismatch)
    ));

    // Release identity mismatch fails with ReleaseIdentity.
    let wrong_release_manifest = ManifestSlot {
        release: "2026.09".to_owned(),
        root_hash,
        uki_sha256: "cc".repeat(32),
    };
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::A,
            &wrong_release_manifest,
            std::slice::from_ref(&uki_path),
            |_| Ok(()),
            extract,
            |_| Ok(()),
        ),
        Err(VerificationError::ReleaseIdentity(_))
    ));

    // Verity verification failure fails with Verity.
    assert!(matches!(
        verify_slot_boundaries(
            BootSlot::A,
            &manifest,
            std::slice::from_ref(&uki_path),
            |_| Ok(()),
            extract,
            |_| Err(VerificationError::Verity),
        ),
        Err(VerificationError::Verity)
    ));
    Ok(())
}
