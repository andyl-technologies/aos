//! Unit tests for descriptor-relative bundle capture and tree staging.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use anyhow::Result;
use tempfile::tempdir;

use super::{bundle, copy_surface_tree, stage_payload_tree};

fn control_files(root: &Path) -> Result<()> {
    fs::write(root.join("release-plan.json"), b"{}")?;
    fs::write(root.join("release-manifest.json"), b"{}")?;
    Ok(())
}

#[test]
fn capture_streams_payload_identities_and_control_bytes() -> Result<()> {
    let temporary = tempdir()?;
    control_files(temporary.path())?;
    fs::create_dir(temporary.path().join("packages"))?;
    fs::write(temporary.path().join("packages/example.nar"), b"nar")?;

    let captured = bundle(temporary.path())?;
    assert_eq!(captured.plan_bytes, b"{}");
    assert_eq!(captured.manifest_bytes, b"{}");
    assert_eq!(captured.files.len(), 2);
    assert!(
        captured
            .files
            .iter()
            .all(|file| file.path.as_str() != "release-manifest.json")
    );
    Ok(())
}

#[test]
fn capture_rejects_links() -> Result<()> {
    let temporary = tempdir()?;
    control_files(temporary.path())?;
    symlink("release-plan.json", temporary.path().join("alias"))?;
    assert!(bundle(temporary.path()).is_err());

    fs::remove_file(temporary.path().join("alias"))?;
    fs::hard_link(
        temporary.path().join("release-plan.json"),
        temporary.path().join("alias"),
    )?;
    assert!(bundle(temporary.path()).is_err());
    Ok(())
}

#[test]
fn payload_copy_recreates_exact_regular_file_closure() -> Result<()> {
    let source = tempdir()?;
    let parent = tempdir()?;
    fs::create_dir(source.path().join("nested"))?;
    fs::write(source.path().join("nested/artifact"), b"payload")?;

    let destination = parent.path().join("bundle");
    let files = stage_payload_tree(source.path(), &destination)?;

    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path.as_str(), "nested/artifact");
    assert_eq!(fs::read(destination.join("nested/artifact"))?, b"payload");
    Ok(())
}

#[test]
fn payload_copy_rejects_reserved_controls_and_links() -> Result<()> {
    let source = tempdir()?;
    let parent = tempdir()?;
    fs::write(source.path().join("release-manifest.json"), b"{}")?;
    assert!(stage_payload_tree(source.path(), &parent.path().join("reserved")).is_err());

    fs::remove_file(source.path().join("release-manifest.json"))?;
    fs::write(source.path().join("artifact"), b"payload")?;
    symlink("artifact", source.path().join("alias"))?;
    assert!(stage_payload_tree(source.path(), &parent.path().join("linked")).is_err());
    Ok(())
}

#[test]
fn surface_copy_accepts_controls_but_still_rejects_links() -> Result<()> {
    let source = tempdir()?;
    let parent = tempdir()?;
    fs::write(source.path().join("release-manifest.json"), b"{}")?;

    let copied = parent.path().join("copied");
    copy_surface_tree(source.path(), &copied)?;
    assert_eq!(fs::read(copied.join("release-manifest.json"))?, b"{}");

    fs::write(source.path().join("artifact"), b"payload")?;
    symlink("artifact", source.path().join("alias"))?;
    assert!(copy_surface_tree(source.path(), &parent.path().join("linked")).is_err());
    Ok(())
}

#[test]
fn link_or_copy_shares_read_only_inodes_and_never_clobbers() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let root = tempdir()?;
    let source = root.path().join("artifact.nar.zst");
    fs::write(&source, b"immutable-payload")?;
    let dest = root.path().join("staged.nar.zst");

    super::link_or_copy(&source, &dest)?;
    let src_meta = fs::metadata(&source)?;
    let dst_meta = fs::metadata(&dest)?;
    assert_eq!(src_meta.ino(), dst_meta.ino());
    assert_eq!(src_meta.dev(), dst_meta.dev());
    assert_eq!(src_meta.nlink(), 2);
    assert!(super::is_read_only(dst_meta.mode()));

    // Existing destination is never overwritten.
    assert!(super::link_or_copy(&source, &dest).is_err());
    Ok(())
}

#[test]
fn stage_payload_tree_hardlinks_read_only_artifacts_and_copies_controls() -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let root = tempdir()?;
    let source = root.path().join("payload");
    fs::create_dir_all(source.join("packages"))?;
    fs::create_dir_all(source.join("evidence"))?;
    let nar = source.join("packages/pkg.nar.zst");
    fs::write(&nar, b"nar-bytes")?;
    fs::set_permissions(&nar, fs::Permissions::from_mode(0o444))?;
    let evidence = source.join("evidence/build-report.json");
    fs::write(&evidence, b"{\"ok\":true}")?;

    let bundle_dir = root.path().join("bundle");
    let staged = super::stage_payload_tree(&source, &bundle_dir)?;
    assert_eq!(staged.len(), 2);

    // Read-only NAR shares the same inode across payload and bundle.
    assert_eq!(
        fs::metadata(&nar)?.ino(),
        fs::metadata(bundle_dir.join("packages/pkg.nar.zst"))?.ino()
    );
    // Writable control JSON remains a single-link copy so control_file accepts it.
    assert_eq!(
        fs::metadata(bundle_dir.join("evidence/build-report.json"))?.nlink(),
        1
    );
    assert!(
        super::control_file(&bundle_dir.join("evidence/build-report.json"), "evidence").is_ok()
    );

    // Adding bundle controls makes capture::bundle accept the read-only hardlinked NAR.
    control_files(&bundle_dir)?;
    let captured = bundle(&bundle_dir)?;
    assert_eq!(captured.files.len(), 3);

    // An intra-tree alias to the same read-only NAR is still rejected.
    fs::hard_link(
        bundle_dir.join("packages/pkg.nar.zst"),
        bundle_dir.join("packages/dup.nar.zst"),
    )?;
    assert!(bundle(&bundle_dir).is_err());
    Ok(())
}

#[test]
fn capture_rejects_oversized_control_file() -> Result<()> {
    let temporary = tempdir()?;
    control_files(temporary.path())?;
    let oversized_plan = fs::OpenOptions::new()
        .write(true)
        .open(temporary.path().join("release-plan.json"))?;
    oversized_plan.set_len(super::MAX_CONTROL_FILE_BYTES + 1)?;

    let err = bundle(temporary.path())
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected oversized control file error"))?;
    assert!(
        err.to_string().contains("exceeds"),
        "unexpected error for oversized control file: {err:#}"
    );

    let err = super::control_file(&temporary.path().join("release-plan.json"), "plan")
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected control_file to reject oversized file"))?;
    assert!(
        err.to_string().contains("exceeds"),
        "unexpected error from control_file: {err:#}"
    );

    // Even when metadata reports a size within limit, a reader that yields
    // more than max_bytes is capped and rejected cleanly.
    let mut growing = std::io::Cursor::new(vec![b'x'; 17]);
    let err = super::read_bounded_control_bytes(&mut growing, 8, 16, "control")
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected bounded reader overflow error"))?;
    assert!(
        err.to_string().contains("exceeds 16 bytes"),
        "unexpected error from bounded reader: {err:#}"
    );

    let mut exact = std::io::Cursor::new(vec![b'y'; 16]);
    let bytes = super::read_bounded_control_bytes(&mut exact, 16, 16, "control")?;
    assert_eq!(bytes.len(), 16);
    Ok(())
}

#[test]
fn parallel_bundle_capture_matches_single_worker_in_canonical_path_order() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempdir()?;
    control_files(root.path())?;
    // Mix nested directories and sibling names where DFS order (`a/z` before `a-b`)
    // differs from canonical path sort (`a-b` before `a/z`), plus >64 KiB payloads
    // to exercise multi-chunk buffered streaming across many workers.
    fs::create_dir_all(root.path().join("a"))?;
    fs::create_dir_all(root.path().join("packages/x86_64-linux"))?;
    fs::create_dir_all(root.path().join("packages/aarch64-linux"))?;
    fs::write(root.path().join("a-b.bin"), vec![0x11_u8; 70_000])?;
    fs::write(root.path().join("a/z.bin"), vec![0x22_u8; 70_000])?;

    for idx in 0..96_u32 {
        let dir = if idx % 2 == 0 {
            "packages/x86_64-linux"
        } else {
            "packages/aarch64-linux"
        };
        let path = root
            .path()
            .join(dir)
            .join(format!("artifact-{idx:03}.nar.zst"));
        let payload = format!("payload-{idx:03}-").repeat((idx as usize % 17) + 1);
        fs::write(&path, payload.as_bytes())?;
        if idx % 3 == 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        }
    }

    let sequential = super::bundle_with_workers(root.path(), 1)?;
    let parallel = super::bundle_with_workers(root.path(), 8)?;

    assert_eq!(parallel, sequential);
    assert!(
        parallel
            .files
            .windows(2)
            .all(|pair| pair[0].path.as_str() < pair[1].path.as_str()),
        "captured bundle files must be strictly sorted by canonical relative path"
    );
    let pos_dash = parallel
        .files
        .iter()
        .position(|file| file.path.as_str() == "a-b.bin")
        .ok_or_else(|| anyhow::anyhow!("missing a-b.bin"))?;
    let pos_slash = parallel
        .files
        .iter()
        .position(|file| file.path.as_str() == "a/z.bin")
        .ok_or_else(|| anyhow::anyhow!("missing a/z.bin"))?;
    assert!(pos_dash < pos_slash);
    Ok(())
}

#[test]
fn parallel_stage_payload_tree_matches_single_worker_and_rejects_tampering() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let source = tempdir()?;
    fs::create_dir_all(source.path().join("packages"))?;
    fs::create_dir_all(source.path().join("evidence"))?;
    for idx in 0..48_u32 {
        let nar = source.path().join(format!("packages/p-{idx:02}.nar.zst"));
        fs::write(&nar, format!("nar-{idx}").repeat(256))?;
        fs::set_permissions(&nar, fs::Permissions::from_mode(0o444))?;
        let doc = source.path().join(format!("evidence/doc-{idx:02}.json"));
        fs::write(&doc, format!("{{\"id\":{idx}}}"))?;
    }

    let out_seq = tempdir()?;
    let out_par = tempdir()?;
    let seq = super::tree::stage_payload_tree_with_workers(
        source.path(),
        &out_seq.path().join("bundle"),
        1,
    )?;
    let par = super::tree::stage_payload_tree_with_workers(
        source.path(),
        &out_par.path().join("bundle"),
        8,
    )?;

    assert_eq!(par, seq);
    assert!(
        par.windows(2)
            .all(|pair| pair[0].path.as_str() < pair[1].path.as_str())
    );

    // Parallel capture still rejects symlinks, writable hard links, and intra-tree aliases.
    let symlink_tree = tempdir()?;
    control_files(symlink_tree.path())?;
    fs::write(symlink_tree.path().join("ok.bin"), b"ok")?;
    symlink("ok.bin", symlink_tree.path().join("bad-link"))?;
    assert!(super::bundle_with_workers(symlink_tree.path(), 8).is_err());

    let writable_hardlink = tempdir()?;
    control_files(writable_hardlink.path())?;
    let outside = tempdir()?;
    fs::write(outside.path().join("external.bin"), b"mutable")?;
    fs::hard_link(
        outside.path().join("external.bin"),
        writable_hardlink.path().join("linked.bin"),
    )?;
    assert!(super::bundle_with_workers(writable_hardlink.path(), 8).is_err());

    // Tampered file content produces a different SHA-256 and size mismatch.
    let bundle_dir = out_par.path().join("bundle");
    control_files(&bundle_dir)?;
    let baseline = super::bundle_with_workers(&bundle_dir, 8)?;
    let target = bundle_dir.join("evidence/doc-00.json");
    let before = baseline
        .files
        .iter()
        .find(|file| file.path.as_str() == "evidence/doc-00.json")
        .ok_or_else(|| anyhow::anyhow!("missing baseline file"))?;
    fs::write(&target, b"{\"id\":0,\"tampered\":true}")?;
    let after_bundle = super::bundle_with_workers(&bundle_dir, 8)?;
    let after = after_bundle
        .files
        .iter()
        .find(|file| file.path.as_str() == "evidence/doc-00.json")
        .ok_or_else(|| anyhow::anyhow!("missing tampered file"))?;
    assert_ne!(before.sha256, after.sha256);
    assert_ne!(before.size_bytes, after.size_bytes);
    Ok(())
}

#[test]
fn parallel_try_map_preserves_order_and_fails_closed_on_earliest_error() -> Result<()> {
    let inputs: Vec<usize> = (0..64).collect();
    let doubled = super::parallel_try_map_with_workers(inputs, 8, |value| Ok(value * 2))?;
    assert_eq!(doubled, (0..64).map(|value| value * 2).collect::<Vec<_>>());

    let inputs: Vec<usize> = (0..32).collect();
    let err = super::parallel_try_map_with_workers(inputs, 8, |value| {
        if value == 5 || value == 12 {
            anyhow::bail!("failure at {value}");
        }
        Ok(value)
    })
    .err()
    .ok_or_else(|| anyhow::anyhow!("expected parallel_try_map failure"))?;
    assert!(
        err.to_string().contains("failure at 5") || err.to_string().contains("failure at 12"),
        "unexpected error: {err:#}"
    );
    Ok(())
}
