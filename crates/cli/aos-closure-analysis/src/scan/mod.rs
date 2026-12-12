//! Per-path content scanner: locate and classify embedded references.
//!
//! Given a *referrer* store path and a set of *target* paths it is known
//! to reference (from `nix-store --query --references`), this module
//! walks the referrer's files and finds where each target's 32-character
//! store hash actually appears — in an ELF section, a shebang, a symlink
//! target, a `pkg-config` file, and so on. The output is a list of
//! [`RefSite`]s per target, which the verdict engine folds into a
//! ruling about whether the reference is load-bearing at runtime.
//!
//! Scanning reads files directly from the local store, so it must run on
//! a host where the closure is realised (the build host). It never
//! follows symlinks out of a store path, and reads symlink *targets* as
//! reference-bearing strings in their own right.

pub mod classify;
pub mod elf;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek as _, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result};
use aos_core::io::{BoundedReadError, read_bounded};
use serde::Serialize;

pub use classify::{FileCategory, RefLocus, split_store_path, store_hash, store_name};

/// Maximum file size buffered completely in memory for ELF/script section
/// classification. Larger regular files fall back to bounded chunked streaming.
const MAX_IN_MEMORY_SCAN_BYTES: usize = 64 * 1024 * 1024;

/// Chunk size read per iteration when streaming files larger than
/// [`MAX_IN_MEMORY_SCAN_BYTES`].
const STREAM_SCAN_CHUNK_BYTES: usize = 256 * 1024;

/// Trailing overlap carried between streaming chunks so 32-byte Nix store
/// hashes straddling a chunk boundary are still matched.
const STREAM_SCAN_OVERLAP_BYTES: usize = 31;

/// Precomputed multi-pattern search state shared across a directory walk.
struct SearchIndex<'a> {
    hashes: &'a [(String, String)],
    needles: &'a [&'a [u8]],
    first_byte: &'a [Vec<usize>; 256],
}

/// One place a reference to a target path was found.
#[derive(Debug, Clone, Serialize)]
pub struct RefSite {
    /// Path of the containing file, relative to the referrer store path.
    pub file: String,
    /// The kind of file the reference lives in.
    pub category: FileCategory,
    /// Where, within that file, the reference string sits.
    pub locus: RefLocus,
}

/// Recursively walks `root` without following symlinks and returns whether any
/// regular file satisfies `predicate`.
fn walk_regular_files<F>(root: &Path, predicate: &F) -> bool
where
    F: Fn(&Path, &fs::Metadata) -> bool,
{
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if walk_regular_files(&p, predicate) {
                return true;
            }
        } else if meta.is_file() && predicate(&p, &meta) {
            return true;
        }
    }
    false
}

/// Returns whether `path` ships any shared library (an `*.so*` file).
///
/// Used to recognise *dead* RPATH/RUNPATH entries: an RPATH that points
/// at a package containing no shared object can never satisfy a runtime
/// load, so the reference that created it is spurious rather than
/// load-bearing. Header-only and build-tool packages are the usual
/// culprits.
pub fn provides_shared_lib(path: &str) -> bool {
    walk_regular_files(Path::new(path), &|p, _| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_shared_object)
    })
}

/// Returns whether `path` ships any executable file.
///
/// "Executable" means a regular file carrying any Unix execute bit.
/// Together with [`provides_shared_lib`] this distinguishes paths that
/// contribute a runnable or loadable artifact from inert ones (headers,
/// data, source) whose presence in a runtime closure is suspect.
pub fn provides_executable(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    walk_regular_files(Path::new(path), &|_, meta| {
        meta.permissions().mode() & 0o111 != 0
    })
}

/// Returns whether a filename names an ELF shared object.
///
/// A real shared library ends in `.so` or carries a versioned suffix
/// (`.so.1`, `.so.6.0`), so the `.so` token must be followed by the end
/// of the name or a `.`. This excludes incidental matches such as the
/// kernel header build artifact `.socket.h.cmd`, where `.so` is part of
/// an unrelated word.
fn is_shared_object(name: &str) -> bool {
    name.match_indices(".so").any(|(i, _)| {
        let after = &name[i + 3..];
        after.is_empty() || after.starts_with('.')
    })
}

/// Scans `referrer` for references to each path in `targets`.
///
/// `targets` maps a 32-character store hash to the full store path it
/// identifies; only those hashes are searched for, so the cost is bound
/// to the referrer's declared dependency set rather than the whole
/// store. The referrer's own hash should be omitted by the caller to
/// avoid self-matches.
///
/// Returns a map from each referenced target path to the deduplicated
/// sites (by file and locus) at which it was found. Targets with no
/// surviving site are omitted.
///
/// # Errors
///
/// Returns an error if the referrer directory cannot be traversed.
/// Individual unreadable files are skipped rather than aborting the
/// scan.
pub fn scan_path(
    referrer: &str,
    targets: &HashMap<String, String>,
) -> Result<HashMap<String, Vec<RefSite>>> {
    // Stable index space for the multi-pattern search.
    let hashes: Vec<(String, String)> = targets
        .iter()
        .map(|(h, p)| (h.clone(), p.clone()))
        .collect();
    let needles: Vec<&[u8]> = hashes.iter().map(|(h, _)| h.as_bytes()).collect();
    let first_byte = build_first_byte_index(&needles);
    let index = SearchIndex {
        hashes: &hashes,
        needles: &needles,
        first_byte: &first_byte,
    };

    let mut out: HashMap<String, Vec<RefSite>> = HashMap::new();
    let mut seen: HashMap<String, std::collections::HashSet<(String, RefLocus)>> = HashMap::new();
    let root = Path::new(referrer);

    visit(root, root, &index, &mut |target, site| {
        let key = (site.file.clone(), site.locus);
        if seen.entry(target.clone()).or_default().insert(key) {
            out.entry(target).or_default().push(site);
        }
    })
    .with_context(|| format!("scanning {referrer}"))?;

    Ok(out)
}

/// Recursively walks `dir`, invoking `emit` for every reference site.
fn visit(
    root: &Path,
    dir: &Path,
    index: &SearchIndex<'_>,
    emit: &mut dyn FnMut(String, RefSite),
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();

        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&path) {
                let bytes = target.to_string_lossy();
                for (idx, _) in find_all(bytes.as_bytes(), index.needles, index.first_byte) {
                    let (_, full) = &index.hashes[idx];
                    emit(
                        full.clone(),
                        RefSite {
                            file: rel.clone(),
                            category: FileCategory::Symlink,
                            locus: RefLocus::SymlinkTarget,
                        },
                    );
                }
            }
        } else if meta.is_dir() {
            visit(root, &path, index, emit)?;
        } else if meta.is_file() {
            scan_file(&path, &rel, index, emit);
        }
    }
    Ok(())
}

/// Reads one regular file and emits a site for every reference found.
///
/// Files up to [`MAX_IN_MEMORY_SCAN_BYTES`] are buffered via [`read_bounded`]
/// so ELF section tables and shebangs can be classified precisely. Larger
/// regular files are stream-scanned in [`STREAM_SCAN_CHUNK_BYTES`] windows
/// carrying [`STREAM_SCAN_OVERLAP_BYTES`] of overlap so 32-byte store hashes
/// straddling chunk boundaries are matched without loading multi-hundred-MiB
/// blobs into RAM.
fn scan_file(
    path: &Path,
    rel: &str,
    index: &SearchIndex<'_>,
    emit: &mut dyn FnMut(String, RefSite),
) {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let meta = match file.metadata() {
        Ok(m) if m.is_file() => m,
        _ => return,
    };

    if meta.len() > MAX_IN_MEMORY_SCAN_BYTES as u64 {
        scan_file_streaming(
            &mut file,
            rel,
            index,
            STREAM_SCAN_CHUNK_BYTES,
            STREAM_SCAN_OVERLAP_BYTES,
            emit,
        );
        return;
    }

    match read_bounded(&mut file, MAX_IN_MEMORY_SCAN_BYTES) {
        Ok(data) => scan_in_memory(&data, rel, index, emit),
        Err(BoundedReadError::ExceedsLimit { .. }) => {
            if file.seek(SeekFrom::Start(0)).is_ok() {
                scan_file_streaming(
                    &mut file,
                    rel,
                    index,
                    STREAM_SCAN_CHUNK_BYTES,
                    STREAM_SCAN_OVERLAP_BYTES,
                    emit,
                );
            }
        }
        Err(BoundedReadError::Io(_)) => {}
    }
}

/// Classifies and emits all reference hits in a buffered regular file.
fn scan_in_memory(
    data: &[u8],
    rel: &str,
    index: &SearchIndex<'_>,
    emit: &mut dyn FnMut(String, RefSite),
) {
    let hits = find_all(data, index.needles, index.first_byte);
    if hits.is_empty() {
        return;
    }

    let head = &data[..data.len().min(2)];
    let base_category = classify::classify_file(rel, head);
    let elf = elf::parse(data);
    let category = match &elf {
        Some(info) if info.is_shared => FileCategory::SharedLib,
        Some(_) => FileCategory::ElfExecutable,
        None => base_category,
    };
    let shebang_end = if base_category == FileCategory::Script {
        data.iter().position(|&b| b == b'\n').unwrap_or(data.len()) as u64
    } else {
        0
    };

    for (idx, offset) in hits {
        let (hash, full) = &index.hashes[idx];
        let locus = locus_for(&elf, base_category, offset as u64, shebang_end, hash);
        emit(
            full.clone(),
            RefSite {
                file: rel.to_string(),
                category,
                locus,
            },
        );
    }
}

/// Streams `reader` in fixed-size chunks with a trailing overlap window so
/// needles straddling a chunk boundary are still matched without buffering the
/// whole file in RAM.
fn scan_file_streaming(
    reader: &mut dyn Read,
    rel: &str,
    index: &SearchIndex<'_>,
    chunk_bytes: usize,
    overlap_bytes: usize,
    emit: &mut dyn FnMut(String, RefSite),
) {
    let chunk_size = chunk_bytes.max(1);
    let mut buffer = vec![0_u8; overlap_bytes.saturating_add(chunk_size)];
    let mut carry_len = 0_usize;
    let mut file_offset = 0_u64;
    let mut base_category: Option<FileCategory> = None;
    let mut shebang_end: Option<u64> = None;

    loop {
        let read_len = match read_up_to(reader, &mut buffer[carry_len..carry_len + chunk_size]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return,
        };

        let total = carry_len + read_len;
        let window = &buffer[..total];

        let category = match base_category {
            Some(cat) => cat,
            None => {
                let head = &window[..window.len().min(2)];
                let cat = classify::classify_file(rel, head);
                base_category = Some(cat);
                if cat == FileCategory::Script {
                    shebang_end = window
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|pos| pos as u64);
                }
                cat
            }
        };

        if category == FileCategory::Script
            && shebang_end.is_none()
            && let Some(pos) = window[carry_len..].iter().position(|&b| b == b'\n')
        {
            shebang_end = Some(file_offset.saturating_add(pos as u64));
        }

        let window_start = file_offset.saturating_sub(carry_len as u64);
        let effective_shebang_end = shebang_end.unwrap_or(u64::MAX);
        for (idx, pos) in find_all(window, index.needles, index.first_byte) {
            // Skip matches wholly contained in the carried overlap prefix; they
            // were already reported on the previous chunk.
            if pos.saturating_add(index.needles[idx].len()) <= carry_len {
                continue;
            }
            let (hash, full) = &index.hashes[idx];
            let abs_offset = window_start.saturating_add(pos as u64);
            let locus = locus_for(&None, category, abs_offset, effective_shebang_end, hash);
            emit(
                full.clone(),
                RefSite {
                    file: rel.to_string(),
                    category,
                    locus,
                },
            );
        }

        file_offset = file_offset.saturating_add(read_len as u64);
        let next_carry = total.min(overlap_bytes);
        if next_carry > 0 {
            buffer.copy_within(total - next_carry..total, 0);
        }
        carry_len = next_carry;
    }
}

/// Fills `buf` from `reader` until full or EOF, retrying `EINTR`.
fn read_up_to(reader: &mut dyn Read, mut buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// Determines the [`RefLocus`] of a hit at `offset` in a file.
fn locus_for(
    elf: &Option<elf::ElfInfo>,
    category: FileCategory,
    offset: u64,
    shebang_end: u64,
    hash: &str,
) -> RefLocus {
    if let Some(info) = elf {
        // Dynamic-linker path and search paths are the strongest signals
        // and are not always inside an obviously-named section.
        if info.interp.as_deref().is_some_and(|s| s.contains(hash)) {
            return RefLocus::ElfInterp;
        }
        if info.runpaths.iter().any(|r| r.contains(hash)) {
            return RefLocus::ElfRunpath;
        }
        return match info.section_at(offset) {
            Some(".interp") => RefLocus::ElfInterp,
            Some(".dynstr") => RefLocus::ElfRunpath,
            Some(".comment") => RefLocus::ElfComment,
            Some(name) if name.starts_with(".note") => RefLocus::ElfComment,
            Some(name) if name.starts_with(".debug") => RefLocus::ElfDebug,
            Some(".symtab" | ".strtab" | ".dynsym") => RefLocus::ElfDebug,
            _ => RefLocus::ElfLoadable,
        };
    }

    match category {
        FileCategory::Script if offset <= shebang_end => RefLocus::Shebang,
        FileCategory::Script => RefLocus::ScriptBody,
        FileCategory::PkgConfig => RefLocus::PkgConfig,
        FileCategory::LibtoolLa => RefLocus::LibtoolLa,
        FileCategory::ConfigScript => RefLocus::ConfigScript,
        FileCategory::Header => RefLocus::Header,
        FileCategory::StaticLib => RefLocus::StaticArchive,
        FileCategory::NixSupport => RefLocus::NixSupport,
        FileCategory::Doc => RefLocus::Doc,
        FileCategory::Source => RefLocus::Source,
        _ => RefLocus::PlainData,
    }
}

/// Builds a 256-way index from a needle's first byte to the needles
/// starting with it, so the search can skip most positions cheaply.
fn build_first_byte_index(needles: &[&[u8]]) -> [Vec<usize>; 256] {
    let mut table: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
    for (i, n) in needles.iter().enumerate() {
        if let Some(&b) = n.first() {
            table[b as usize].push(i);
        }
    }
    table
}

/// Finds every `(needle_index, offset)` occurrence of any needle in
/// `haystack` using the first-byte index to prune comparisons.
fn find_all(
    haystack: &[u8],
    needles: &[&[u8]],
    first_byte: &[Vec<usize>; 256],
) -> Vec<(usize, usize)> {
    let mut hits = Vec::new();
    if haystack.is_empty() {
        return hits;
    }
    for (pos, &b) in haystack.iter().enumerate() {
        let candidates = &first_byte[b as usize];
        if candidates.is_empty() {
            continue;
        }
        for &idx in candidates {
            let n = needles[idx];
            if haystack.len() - pos >= n.len() && &haystack[pos..pos + n.len()] == n {
                hits.push((idx, pos));
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_object_name_matching() {
        assert!(is_shared_object("libsystemd.so"));
        assert!(is_shared_object("libc.so.6"));
        assert!(is_shared_object("libfoo.so.1.2.3"));
        // Kernel-header build artifacts must not count as libraries.
        assert!(!is_shared_object(".socket.h.cmd"));
        assert!(!is_shared_object(".sonet.h.cmd"));
        assert!(!is_shared_object("sound.h"));
        assert!(!is_shared_object("resolv.conf"));
    }

    #[test]
    fn finds_multiple_needles() {
        let needles: Vec<&[u8]> = vec![b"abcd", b"wxyz"];
        let idx = build_first_byte_index(&needles);
        let hits = find_all(b"__abcd__wxyz__abcd", &needles, &idx);
        assert_eq!(hits, vec![(0, 2), (1, 8), (0, 14)]);
    }

    #[test]
    fn scans_a_directory_tree() {
        let dir = tempfile::tempdir().unwrap();
        let hash = "0000000000000000000000000000aaaa";
        let dep = format!("/nix/store/{hash}-libdep-1.0");
        fs::create_dir_all(dir.path().join("lib/pkgconfig")).unwrap();
        fs::write(
            dir.path().join("lib/pkgconfig/foo.pc"),
            format!("libdir={dep}/lib\n"),
        )
        .unwrap();

        let mut targets = HashMap::new();
        targets.insert(hash.to_string(), dep.clone());
        let found = scan_path(&dir.path().to_string_lossy(), &targets).unwrap();
        let sites = found.get(&dep).expect("dep found");
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].locus, RefLocus::PkgConfig);
    }

    #[test]
    fn streaming_scan_matches_hashes_straddling_chunk_boundaries() {
        let hash_split_31_1 = "1111111111111111111111111111aaaa";
        let hash_split_16_16 = "2222222222222222222222222222bbbb";
        let hash_split_1_31 = "3333333333333333333333333333cccc";
        let hash_exact_end = "4444444444444444444444444444dddd";

        let hashes = vec![
            (
                hash_split_31_1.to_string(),
                format!("/nix/store/{hash_split_31_1}-a"),
            ),
            (
                hash_split_16_16.to_string(),
                format!("/nix/store/{hash_split_16_16}-b"),
            ),
            (
                hash_split_1_31.to_string(),
                format!("/nix/store/{hash_split_1_31}-c"),
            ),
            (
                hash_exact_end.to_string(),
                format!("/nix/store/{hash_exact_end}-d"),
            ),
        ];
        let needles: Vec<&[u8]> = hashes.iter().map(|(h, _)| h.as_bytes()).collect();
        let first_byte = build_first_byte_index(&needles);
        let index = SearchIndex {
            hashes: &hashes,
            needles: &needles,
            first_byte: &first_byte,
        };

        // Construct a 4-chunk buffer using the production chunk and overlap constants,
        // placing one 32-byte hash across each chunk boundary in all edge splits.
        let chunk = STREAM_SCAN_CHUNK_BYTES;
        let mut payload = vec![b'.'; chunk * 4 + 64];
        // Boundary 1: 31 bytes in chunk 0, 1 byte in chunk 1.
        payload[chunk - 31..chunk + 1].copy_from_slice(hash_split_31_1.as_bytes());
        // Boundary 2: 16 bytes in chunk 1, 16 bytes in chunk 2.
        payload[chunk * 2 - 16..chunk * 2 + 16].copy_from_slice(hash_split_16_16.as_bytes());
        // Boundary 3: 1 byte in chunk 2, 31 bytes in chunk 3.
        payload[chunk * 3 - 1..chunk * 3 + 31].copy_from_slice(hash_split_1_31.as_bytes());
        // Ends exactly on boundary 4 (all 32 bytes inside chunk 3) — must match once.
        payload[chunk * 4 - 32..chunk * 4].copy_from_slice(hash_exact_end.as_bytes());

        let mut cursor = io::Cursor::new(payload);
        let mut emitted = Vec::new();
        scan_file_streaming(
            &mut cursor,
            "share/blob.dat",
            &index,
            STREAM_SCAN_CHUNK_BYTES,
            STREAM_SCAN_OVERLAP_BYTES,
            &mut |target, site| emitted.push((target, site)),
        );

        let targets_found: Vec<&str> = emitted.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            targets_found,
            vec![
                hashes[0].1.as_str(),
                hashes[1].1.as_str(),
                hashes[2].1.as_str(),
                hashes[3].1.as_str(),
            ]
        );
        assert!(
            emitted
                .iter()
                .all(|(_, site)| site.category == FileCategory::Data
                    && site.locus == RefLocus::PlainData)
        );
    }
}
