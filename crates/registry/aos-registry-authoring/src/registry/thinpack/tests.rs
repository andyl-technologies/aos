//! Unit tests and benchmarks for thin packfile generation and delta encoding.

use super::delta::{build_suffix_array, encode_delta};
use super::{OBJ_BLOB, write_obj_header, write_thin_pack};

/// Reference delta applier, used to round-trip the encoder.
fn apply_delta(base: &[u8], delta: &[u8]) -> Vec<u8> {
    let mut i = 0;
    let read_varint = |delta: &[u8], i: &mut usize| -> usize {
        let mut value = 0usize;
        let mut shift = 0;
        loop {
            let byte = delta[*i];
            *i += 1;
            value |= ((byte & 0x7f) as usize) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        value
    };
    let _base_size = read_varint(delta, &mut i);
    let target_size = read_varint(delta, &mut i);
    let mut out = Vec::with_capacity(target_size);
    while i < delta.len() {
        let opcode = delta[i];
        i += 1;
        if opcode & 0x80 != 0 {
            let mut off = 0usize;
            for b in 0..4 {
                if opcode & (1 << b) != 0 {
                    off |= (delta[i] as usize) << (8 * b);
                    i += 1;
                }
            }
            let mut size = 0usize;
            for b in 0..3 {
                if opcode & (1 << (4 + b)) != 0 {
                    size |= (delta[i] as usize) << (8 * b);
                    i += 1;
                }
            }
            if size == 0 {
                size = 0x10000;
            }
            out.extend_from_slice(&base[off..off + size]);
        } else {
            let n = opcode as usize;
            out.extend_from_slice(&delta[i..i + n]);
            i += n;
        }
    }
    out
}

fn roundtrip(base: &[u8], target: &[u8]) {
    // Exercise both the hash fallback and the suffix-array encoder.
    let sa = build_suffix_array(base);
    for delta in [
        encode_delta(base, target, None),
        encode_delta(base, target, Some(&sa)),
    ] {
        assert_eq!(
            apply_delta(base, &delta),
            target,
            "delta round-trip mismatch"
        );
    }
}

#[test]
fn delta_roundtrips_identical() {
    let data = b"the quick brown fox jumps over the lazy dog".repeat(20);
    roundtrip(&data, &data);
}

#[test]
fn delta_roundtrips_small_edit() {
    let base = b"the quick brown fox jumps over the lazy dog".repeat(20);
    let mut target = base.clone();
    target.splice(50..60, b"CHANGED!!!".iter().copied());
    target.extend_from_slice(b"trailing addition");
    roundtrip(&base, &target);
}

#[test]
fn delta_roundtrips_disjoint() {
    roundtrip(
        b"completely different base content here",
        b"unrelated target data entirely",
    );
}

#[test]
fn delta_roundtrips_empty_base() {
    roundtrip(b"", b"new content with no base at all");
}

#[test]
fn obj_header_encodes_type_and_size() {
    // blob (3) of size 0x0f fits in one byte: type<<4 | size.
    let mut out = Vec::new();
    write_obj_header(&mut out, OBJ_BLOB, 0x0f);
    assert_eq!(out, vec![(OBJ_BLOB << 4) | 0x0f]);
    // size 0x10 needs a continuation byte.
    let mut out = Vec::new();
    write_obj_header(&mut out, OBJ_BLOB, 0x10);
    assert_eq!(out, vec![(OBJ_BLOB << 4) | 0x80, 0x01]);
}

/// A deterministic per-`(seed, line)` value, so unchanged lines stay
/// byte-identical across versions while distinct files have distinct
/// content.
fn line_val(seed: usize, line: usize) -> u64 {
    let mut h = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (line as u64).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 29;
    h
}

/// Deterministic, registry-like file content; `version > 0` perturbs a few
/// lines to model an incremental edit.
fn gen_file(seed: usize, version: usize) -> Vec<u8> {
    let mut s = String::new();
    for line in 0..120 {
        if version > 0 && line % 30 == 7 {
            s.push_str(&format!(
                "edited line {line} v{version}: {:016x}\n",
                line_val(seed, line)
            ));
        } else {
            s.push_str(&format!(
                "field_{line} = \"{:016x}-{:016x}\"\n",
                line_val(seed, line),
                line_val(seed, line + 1000)
            ));
        }
    }
    s.into_bytes()
}

/// Compare our thin pack against `git pack-objects --thin` on a realistic
/// two-release fixture, both wrapped with the production zstd flags. Prints
/// raw and zstd sizes; run with:
///   cargo test -p aos-registry-authoring --lib thinpack::tests::bench_thin_pack -- --ignored --nocapture
#[test]
#[ignore]
fn bench_thin_pack_size_vs_git() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let tmp = tempfile::TempDir::new().unwrap();
    let repo = tmp.path().join("reg");
    std::fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q", "--object-format=sha256"]);
    git(&["config", "user.email", "a@example.com"]);
    git(&["config", "user.name", "a"]);
    git(&["config", "commit.gpgsign", "false"]);

    let pkgs = repo.join("packages");
    std::fs::create_dir_all(&pkgs).unwrap();
    for i in 0..200 {
        std::fs::write(pkgs.join(format!("pkg-{i:03}.toml")), gen_file(i, 0)).unwrap();
    }
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "v1"]);
    let v1 = git(&["rev-parse", "HEAD"]);

    for i in (0..200).step_by(4) {
        std::fs::write(pkgs.join(format!("pkg-{i:03}.toml")), gen_file(i, 1)).unwrap();
    }
    std::fs::rename(pkgs.join("pkg-001.toml"), pkgs.join("pkg-001-renamed.toml")).unwrap();
    for i in 200..205 {
        std::fs::write(pkgs.join(format!("pkg-{i:03}.toml")), gen_file(i, 0)).unwrap();
    }
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "v2"]);
    let v2 = git(&["rev-parse", "HEAD"]);

    // Our pack.
    let ours = tmp.path().join("ours.pack");
    write_thin_pack(&repo, &v1, &v2, &ours).unwrap();

    // git's pack (same tuning the producer used historically).
    let mut child = Command::new("git")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "pack-objects",
            "--thin",
            "--stdout",
            "--compression=0",
            "--window=350",
            "--depth=50",
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{v2}\n^{v1}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git pack-objects: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let git_pack = tmp.path().join("git.pack");
    std::fs::write(&git_pack, &out.stdout).unwrap();

    let zst = |p: &std::path::Path| -> u64 {
        let dst = format!("{}.zst", p.display());
        let o = Command::new("zstd")
            .args([
                "--ultra",
                "-22",
                "--long=27",
                "-q",
                "-f",
                "-o",
                &dst,
                p.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "zstd: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        std::fs::metadata(&dst).unwrap().len()
    };

    let (our_raw, git_raw) = (
        std::fs::metadata(&ours).unwrap().len(),
        std::fs::metadata(&git_pack).unwrap().len(),
    );
    let (our_z, git_z) = (zst(&ours), zst(&git_pack));
    println!("[bench] raw  pack: ours={our_raw} git={git_raw}");
    println!(
        "[bench] zstd pack: ours={our_z} git={git_z}  (ours/git = {:.3}x)",
        our_z as f64 / git_z as f64
    );
}
