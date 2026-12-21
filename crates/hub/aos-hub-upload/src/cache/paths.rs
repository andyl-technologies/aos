//! Which file goes where in a binary cache, and what is wrong with it.
//!
//! ```text
//! nar/<any name>.nar[.zst|.xz]   the contents of one store path
//! <store hash>.narinfo           its description, which names the archive
//! ```

/// Characters Nix uses in store hashes: no `e`, `o`, `t` or `u`.
const NIX_BASE32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
const STORE_HASH_LENGTH: usize = 32;

/// Returns the cache path for a chosen file.
///
/// `name` is the file's name, or its path inside a chosen folder. Folders
/// above the cache's own layout are ignored.
///
/// # Errors
///
/// Explains why the file cannot be part of a binary cache.
pub(crate) fn cache_path(name: &str) -> Result<String, String> {
    let file = name.rsplit('/').next().unwrap_or(name);
    if file.is_empty() || file.chars().any(char::is_control) || file.contains('\\') {
        return Err("The file name contains characters a cache can't store.".into());
    }

    if let Some(hash) = file.strip_suffix(".narinfo") {
        if !is_store_hash(hash) {
            return Err(
                "A .narinfo file is named after its store path's 32-character hash. Rename it, or export it again."
                    .into(),
            );
        }
        return Ok(file.to_owned());
    }
    if [".nar", ".nar.zst", ".nar.xz"]
        .iter()
        .any(|extension| file.len() > extension.len() && file.ends_with(extension))
    {
        return Ok(format!("nar/{file}"));
    }
    if file == "nix-cache-info" {
        return Err("The Hub writes nix-cache-info itself, from this cache's settings.".into());
    }
    if file.ends_with(".nar.gz") || file.ends_with(".nar.bz2") {
        return Err("Compress archives with zstd or xz, or leave them uncompressed.".into());
    }
    Err("Only .nar, .nar.zst, .nar.xz and .narinfo files belong in a binary cache.".into())
}

fn is_store_hash(value: &str) -> bool {
    value.len() == STORE_HASH_LENGTH && value.bytes().all(|byte| NIX_BASE32.contains(&byte))
}

/// Checks a `.narinfo` file and returns the archive it describes.
///
/// # Errors
///
/// Explains which required line is missing or contradicts the file's name.
pub(crate) fn described_archive(path: &str, text: &str) -> Result<String, String> {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("The file has no {name} line, so Nix couldn't use it."))
    };

    let store_path = field("StorePath")?;
    let archive = field("URL")?;
    field("NarHash")?;
    field("NarSize")?;

    let expected = path.strip_suffix(".narinfo").unwrap_or(path);
    let described = store_path
        .rsplit('/')
        .next()
        .and_then(|name| name.split('-').next())
        .unwrap_or_default();
    if described != expected {
        return Err(format!(
            "The file is named after {expected} but describes {store_path}."
        ));
    }
    if !archive.starts_with("nar/") || archive.contains("..") {
        return Err(format!(
            "The file says its archive is at {archive}. Archives in this cache are under nar/."
        ));
    }
    Ok(archive.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";

    #[test]
    fn files_map_to_the_cache_layout() {
        assert_eq!(cache_path("hello.nar.zst").unwrap(), "nar/hello.nar.zst");
        assert_eq!(cache_path("export/nar/hello.nar").unwrap(), "nar/hello.nar");
        let info = format!("export/{HASH}.narinfo");
        assert_eq!(cache_path(&info).unwrap(), format!("{HASH}.narinfo"));
    }

    #[test]
    fn unsuitable_files_get_a_reason() {
        assert!(cache_path("photo.png").unwrap_err().contains(".narinfo"));
        assert!(cache_path("hello.narinfo").unwrap_err().contains("32"));
        assert!(cache_path("a.nar.gz").unwrap_err().contains("zstd"));
        assert!(
            cache_path("nix-cache-info")
                .unwrap_err()
                .contains("settings")
        );
        assert!(cache_path(".nar").is_err());
        assert!(cache_path("a\nb.nar").is_err());
    }

    #[test]
    fn descriptions_must_match_their_name_and_layout() {
        let path = format!("{HASH}.narinfo");
        let text = format!(
            "StorePath: /nix/store/{HASH}-hello\nURL: nar/hello.nar.zst\nNarHash: sha256:x\nNarSize: 9\n"
        );
        assert_eq!(
            described_archive(&path, &text).unwrap(),
            "nar/hello.nar.zst"
        );

        let other = format!("{}.narinfo", "1".repeat(32));
        assert!(
            described_archive(&other, &text)
                .unwrap_err()
                .contains("describes")
        );
        let no_size = text.replace("NarSize: 9\n", "");
        assert!(
            described_archive(&path, &no_size)
                .unwrap_err()
                .contains("NarSize")
        );
        let outside = text.replace("nar/hello", "../hello");
        assert!(described_archive(&path, &outside).is_err());
    }
}
