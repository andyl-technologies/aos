//! Automated `Terrane.Programs` <-> `modules/services/terrane.nix` <->
//! `crates/terrane/terrane-cli` capability-isolation audit.
//!
//! Parses the authoritative Lean formal capability matrix in
//! `formal/terrane/Terrane/Programs.lean`, cross-checks it against
//! `formal/terrane/vectors/programs/table.expected.json`, and verifies that
//! `modules/services/terrane.nix` and `crates/terrane/terrane-cli/{Cargo.toml,BUILD.bazel}`
//! enforce every role-isolation invariant:
//!
//! 1. `one_compactor_signing_keys`: only `terrane-compact` holds `.snapshotKey`
//!    and `.timestampKey` (`snapshotKeyFile` / `tsKeyFile` mounted read-only on
//!    `terrane-compact.service` and absent from every other systemd unit).
//! 2. Distinct role credentials in `bucket` mode: `activeBucketRoleEnvFiles`
//!    enforces uniqueness across enabled roles so gateway/compactor/collector/cache
//!    cannot share one `EnvironmentFile`.
//! 3. Read-only store path on `terrane-cached` (both legacy `terrane-cached` and
//!    per-domain `mkDomainCacheServices` `cacheUnit`): `localStorePath` is
//!    strictly in `ReadOnlyPaths` and never in `ReadWritePaths`.
//! 4. Collector-owned `${localStorePath}/gc` isolation: owned by `terrane-gc`
//!    and listed in `InaccessiblePaths = ["-${localStorePath}/gc"]` for every
//!    non-GC directory-mode daemon (`terraned`, `terrane-compact`,
//!    `terrane-cached`, and per-domain `${cacheUnit}`).
//! 5. Network-less isolation for `terrane-seal` (`PrivateNetwork = "yes"`,
//!    `RestrictAddressFamilies = ["AF_UNIX"]`) and `terrane-fuse`
//!    (`RestrictAddressFamilies = ["AF_UNIX"]`).
//! 6. Distinct daemon system accounts matching `Terrane.Programs`.
//! 7. `terrane-cli` (`Cargo.toml` `[dependencies]` and `BUILD.bazel` `CLI_DEPS`)
//!    does not link `terrane-compact`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use terrane_conformance::{load_program_table, vectors_root};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedLeanProgram {
    name: String,
    identity: String,
    denied: BTreeSet<String>,
}

fn repo_root() -> PathBuf {
    if let Ok(root) = env::var("TERRANE_REPO_ROOT") {
        let p = PathBuf::from(root);
        if p.join("formal/terrane/Terrane/Programs.lean").is_file() {
            return p;
        }
    }

    if let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") {
        let candidate = PathBuf::from(manifest_dir).join("../../..");
        if candidate
            .join("formal/terrane/Terrane/Programs.lean")
            .is_file()
        {
            return candidate;
        }
    }

    PathBuf::from(".")
}

fn read_text(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    }
}

/// Parses every `def <ident> : Program where` block in `Programs.lean`.
fn parse_programs_lean(src: &str) -> Result<Vec<ParsedLeanProgram>, String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut programs = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("def ") && trimmed.ends_with(": Program where") {
            let mut block_lines = Vec::new();
            i += 1;
            while i < lines.len() {
                let line = lines[i];
                if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
                    break;
                }
                block_lines.push(line);
                i += 1;
            }
            let block = block_lines.join("\n");

            let name = extract_quoted_field(&block, "name :=")?;
            let identity = extract_line_field(&block, "identity :=")?;
            let denied = extract_denied_list(&block)?;
            programs.push(ParsedLeanProgram {
                name,
                identity,
                denied,
            });
        } else {
            i += 1;
        }
    }

    if programs.is_empty() {
        return Err("no `Program` definitions found in Programs.lean".to_owned());
    }
    Ok(programs)
}

fn extract_quoted_field(block: &str, prefix: &str) -> Result<String, String> {
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let rest = rest.trim();
            if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Ok(inner.to_owned());
            }
        }
    }
    Err(format!("missing `{prefix}` field in Program block"))
}

fn extract_line_field(block: &str, prefix: &str) -> Result<String, String> {
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return Ok(rest.trim().to_owned());
        }
    }
    Err(format!("missing `{prefix}` field in Program block"))
}

fn extract_denied_list(block: &str) -> Result<BTreeSet<String>, String> {
    let Some(idx) = block.find("denied :=") else {
        return Err("missing `denied :=` field in Program block".to_owned());
    };
    let rest = &block[idx..];
    let Some(open) = rest.find('[') else {
        return Err("missing `[` in `denied :=` list".to_owned());
    };
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find(']') else {
        return Err("missing `]` in `denied :=` list".to_owned());
    };
    let inner = &after_open[..close];

    let mut out = BTreeSet::new();
    for token in inner.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let cap = t
            .strip_prefix('.')
            .ok_or_else(|| format!("expected `.capability` token, found `{t}`"))?;
        out.insert(cap.to_owned());
    }
    Ok(out)
}

/// Extracts a brace-balanced block starting at the trailing `{` of `anchor`
/// (or the first `{` after `anchor` when `anchor` does not end with `{`).
fn extract_brace_block<'a>(src: &'a str, anchor: &str) -> Result<&'a str, String> {
    let Some(pos) = src.find(anchor) else {
        return Err(format!("missing `{anchor}` block in Nix module"));
    };
    let start = if anchor.ends_with('{') {
        pos + anchor.len() - 1
    } else {
        let rest = &src[pos + anchor.len()..];
        let Some(open_rel) = rest.find('{') else {
            return Err(format!("missing opening `{{` after `{anchor}`"));
        };
        pos + anchor.len() + open_rel
    };
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut idx = start;

    while idx < bytes.len() {
        let b = bytes[idx];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            idx += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        match b {
            b'#' => in_line_comment = true,
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(&src[start..=idx]);
                }
            }
            _ => {}
        }
        idx += 1;
    }

    Err(format!("unclosed brace block for `{anchor}`"))
}

/// Extracts a bracket-balanced `[ ... ]` slice after `key =` inside a block.
fn extract_bracket_attr<'a>(block: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr} =");
    let pos = block.find(&needle)?;
    let rest = &block[pos + needle.len()..];
    let open_rel = rest.find('[')?;
    let start = pos + needle.len() + open_rel;
    let bytes = block.as_bytes();
    let mut depth = 0usize;
    let mut idx = start;
    while idx < bytes.len() {
        match bytes[idx] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&block[start..=idx]);
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

/// Strips Nix `# ...` line comments so commented-out lines cannot spoof or
/// false-positive capability assertions.
fn strip_nix_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let mut in_str = false;
        let mut esc = false;
        let mut cut = line.len();
        for (i, ch) in line.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if ch == '"' {
                in_str = true;
            } else if ch == '#' {
                cut = i;
                break;
            }
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn audit_lean_programs(lean_src: &str) -> Result<BTreeMap<String, ParsedLeanProgram>, String> {
    let programs = parse_programs_lean(lean_src)?;
    let mut by_name = BTreeMap::new();
    for p in programs {
        if by_name.insert(p.name.clone(), p.clone()).is_some() {
            return Err(format!("duplicate program `{}` in Programs.lean", p.name));
        }
    }

    // Verify `one_compactor_signing_keys`: ONLY `terrane-compact` holds
    // `snapshotKey` and `timestampKey`, and `terrane-compact` denies `token`.
    for (name, p) in &by_name {
        let may_snap = !p.denied.contains("snapshotKey");
        let may_ts = !p.denied.contains("timestampKey");
        if name == "terrane-compact" {
            if !may_snap || !may_ts {
                return Err("terrane-compact must be allowed snapshotKey and timestampKey".into());
            }
            if !p.denied.contains("token") {
                return Err("terrane-compact must deny `.token`".into());
            }
            if !p.denied.contains("storeDelete") || !p.denied.contains("walWrite") {
                return Err("terrane-compact must deny `.storeDelete` and `.walWrite`".into());
            }
        } else if may_snap || may_ts {
            return Err(format!(
                "program `{name}` must deny `.snapshotKey` and `.timestampKey`"
            ));
        }
    }

    // Verify `one_collector`: among system daemons, only `terrane-gc` holds `storeDelete`.
    let mut daemon_users = BTreeSet::new();
    for (name, p) in &by_name {
        if let Some(user) = p
            .identity
            .strip_prefix(".system \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            if !daemon_users.insert(user.to_owned()) {
                return Err(format!("duplicate daemon user `{user}` in Programs.lean"));
            }
            let may_del = !p.denied.contains("storeDelete");
            if name == "terrane-gc" {
                if !may_del || !p.denied.contains("walWrite") {
                    return Err(
                        "terrane-gc must hold `.storeDelete` and deny `.walWrite`".to_owned()
                    );
                }
            } else if may_del {
                return Err(format!("daemon `{name}` must deny `.storeDelete`"));
            }
        }
    }

    if daemon_users.len() != 6 {
        return Err(format!(
            "expected 6 distinct daemon users in Programs.lean, found {}",
            daemon_users.len()
        ));
    }

    // Verify `terrane-cached` denies `storeWrite`, `walWrite`, `storeDelete`, `sealedWrite`.
    let cached = by_name
        .get("terrane-cached")
        .ok_or("missing `terrane-cached` in Programs.lean")?;
    for cap in ["storeWrite", "walWrite", "storeDelete", "sealedWrite"] {
        if !cached.denied.contains(cap) {
            return Err(format!("terrane-cached must deny `.{cap}`"));
        }
    }

    // Verify `terrane-seal` and `terrane-fuse` deny `network` and `token`.
    for isolated in ["terrane-seal", "terrane-fuse"] {
        let p = by_name
            .get(isolated)
            .ok_or_else(|| format!("missing `{isolated}` in Programs.lean"))?;
        if !p.denied.contains("network") || !p.denied.contains("token") {
            return Err(format!("{isolated} must deny `.network` and `.token`"));
        }
    }

    // Verify required theorems exist in Programs.lean.
    for thm in [
        "theorem one_compactor_signing_keys",
        "theorem one_collector",
        "theorem compactor_never_deletes",
        "theorem sealer_isolated",
        "theorem fuse_isolated",
        "theorem daemon_users_distinct",
    ] {
        if !lean_src.contains(thm) {
            return Err(format!("missing `{thm}` in Programs.lean"));
        }
    }

    Ok(by_name)
}

fn audit_terrane_nix(
    nix_src: &str,
    lean_programs: &BTreeMap<String, ParsedLeanProgram>,
) -> Result<(), String> {
    let clean = strip_nix_comments(nix_src);

    // 1. Every system daemon user from `Programs.lean` must be provisioned in
    //    `principal.effects` with distinct definitions.
    let principals_block = extract_brace_block(&clean, "principal.effects =")?;
    for prog in lean_programs.values() {
        if let Some(user) = prog
            .identity
            .strip_prefix(".system \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            let needle = format!("{user} = {{");
            if !principals_block.contains(&needle) {
                return Err(format!(
                    "system daemon user `{user}` (from Programs.lean `{}`) missing from `principal.effects`",
                    prog.name
                ));
            }
        }
    }

    // 2. Distinct role credentials in `bucket` mode: `activeBucketRoleEnvFiles`
    //    must collect per-role env files and assert uniqueness.
    if !clean.contains("activeBucketRoleEnvFiles = lib.optionals (cfg.storeKind == \"bucket\")") {
        return Err("missing bucket-mode `activeBucketRoleEnvFiles` credential check".into());
    }
    if !clean.contains(
        "builtins.length (lib.unique activeBucketRoleEnvFiles)\n          == builtins.length activeBucketRoleEnvFiles",
    ) && !clean.contains(
        "builtins.length (lib.unique activeBucketRoleEnvFiles) == builtins.length activeBucketRoleEnvFiles",
    ) {
        return Err("missing uniqueness assertion over `activeBucketRoleEnvFiles`".into());
    }
    for role_env in [
        "cfg.gateway.environmentFile",
        "cfg.compactor.environmentFile",
        "cfg.collector.environmentFile",
        "cfg.cache.environmentFile",
    ] {
        if !clean.contains(role_env) {
            return Err(format!("missing per-role `{role_env}` option/wiring"));
        }
    }

    // 3. Extract each native service block (searching strictly inside
    //    `aos.services =` so identity/directory entries with the same names
    //    are never matched) and verify capability isolation.
    let services_pos = clean
        .find("aos.services =")
        .ok_or("missing `aos.services =` section in pkgs/tools/_terrane/module.nix")?;
    let services_section = &clean[services_pos..];
    let terraned_block = extract_brace_block(services_section, "terraned = {")?;
    let gc_block = extract_brace_block(services_section, "terrane-gc = {")?;
    let compact_block = extract_brace_block(services_section, "terrane-compact = {")?;
    let seal_block = extract_brace_block(services_section, "terrane-seal = {")?;
    let cached_block = extract_brace_block(services_section, "terrane-cached = {")?;
    let fuse_block = extract_brace_block(services_section, "terrane-fuse =")?;
    let dom_seal_block = extract_brace_block(&clean, "${sealUnit} = {")?;
    let dom_cache_block = extract_brace_block(&clean, "${cacheUnit} = {")?;

    // 3a. `one_compactor_signing_keys`: ONLY `terrane-compact` gets `snapshotKeyFile` / `tsKeyFile`.
    if !compact_block.contains("cfg.compactor.snapshotKeyFile")
        || !compact_block.contains("cfg.compactor.tsKeyFile")
    {
        return Err("terrane-compact must mount snapshotKeyFile and tsKeyFile read-only".into());
    }
    for (label, blk) in [
        ("terraned", terraned_block),
        ("terrane-gc", gc_block),
        ("terrane-seal", seal_block),
        ("terrane-cached", cached_block),
        ("terrane-fuse", fuse_block),
        ("domain-seal", dom_seal_block),
        ("domain-cache", dom_cache_block),
    ] {
        if blk.contains("snapshotKeyFile") || blk.contains("tsKeyFile") {
            return Err(format!(
                "non-compactor service `{label}` must NEVER reference snapshotKeyFile or tsKeyFile"
            ));
        }
    }

    // 3b. `terrane-cached` (legacy and per-domain) MUST mount `localStorePath`
    //     strictly `access = "read-only"` and NEVER `access = "read-write"`.
    for (label, blk) in [
        ("terrane-cached", cached_block),
        ("domain-cache", dom_cache_block),
    ] {
        let store_mount = extract_brace_block(blk, "name = \"store\";").or_else(|_| {
            blk.find("source = localStorePath;")
                .map(|idx| {
                    let start = blk[..idx].rfind('{').unwrap_or(0);
                    let end = blk[idx..].find('}').map_or(blk.len(), |off| idx + off + 1);
                    &blk[start..end]
                })
                .ok_or_else(|| format!("`{label}` missing `localStorePath` storage mount"))
        })?;
        if store_mount.contains("access = \"read-write\"") {
            return Err(format!(
                "`{label}` MUST NOT mount `localStorePath` with `access = \"read-write\"` (violates ReadOnly)"
            ));
        }
        if !store_mount.contains("access = \"read-only\"") {
            return Err(format!(
                "`{label}` must mount `localStorePath` with `access = \"read-only\"` in directory mode"
            ));
        }
    }

    // 3c. Collector state directory `${localStorePath}/gc` owned by `terrane-gc`
    //     and inaccessible mount hiding `${localStorePath}/gc` on all non-GC daemons.
    if !clean.contains("\"d ${localStorePath}/gc 2770 terrane-gc terrane-gc - -\"") {
        return Err("tmpfiles must provision `${localStorePath}/gc` owned by `terrane-gc`".into());
    }
    let gc_inacc_def = extract_brace_block(&clean, "storeGcInaccessibleMount =")?;
    if !gc_inacc_def.contains("source = \"${localStorePath}/gc\";")
        || !gc_inacc_def.contains("access = \"inaccessible\";")
    {
        return Err(
            "storeGcInaccessibleMount must mark `${localStorePath}/gc` with `access = \"inaccessible\"`"
                .into(),
        );
    }
    for (label, blk) in [
        ("terraned", terraned_block),
        ("terrane-compact", compact_block),
        ("terrane-cached", cached_block),
        ("domain-cache", dom_cache_block),
    ] {
        if !blk.contains("storeGcInaccessibleMount") {
            return Err(format!(
                "`{label}` missing `storeGcInaccessibleMount` hiding `${{localStorePath}}/gc`"
            ));
        }
    }
    if gc_block.contains("storeGcInaccessibleMount")
        || gc_block.contains("access = \"inaccessible\"")
    {
        return Err("terrane-gc must retain access to `${localStorePath}/gc`".into());
    }

    // 3d. `sealer_isolated` & `fuse_isolated`: network-less isolation.
    let seal_iso = extract_brace_block(&clean, "sealIsolation =")?;
    if !seal_iso.contains("network = \"private\"") {
        return Err("`sealIsolation` must enforce `network = \"private\"`".into());
    }
    let seal_hard = extract_brace_block(&clean, "sealHardening =")?;
    let Some(seal_nf) = extract_bracket_attr(seal_hard, "network_families") else {
        return Err("`sealHardening` missing `network_families`".into());
    };
    if seal_nf.contains("ipv4") || seal_nf.contains("ipv6") {
        return Err("`sealHardening` must not permit ipv4/ipv6".into());
    }
    for (label, blk) in [
        ("terrane-seal", seal_block),
        ("domain-seal", dom_seal_block),
    ] {
        if !blk.contains("isolation = sealIsolation;")
            || !blk.contains("policy.hardening = sealHardening;")
        {
            return Err(format!(
                "`{label}` must apply `sealIsolation` and `sealHardening`"
            ));
        }
    }
    let fuse_hard = extract_brace_block(&clean, "fuseHardening =")?;
    let Some(fuse_nf) = extract_bracket_attr(fuse_hard, "network_families") else {
        return Err("`fuseHardening` missing `network_families`".into());
    };
    if fuse_nf.contains("ipv4") || fuse_nf.contains("ipv6") {
        return Err("`fuseHardening` must not permit ipv4/ipv6".into());
    }
    if !fuse_block.contains("hardening = fuseHardening;") {
        return Err("terrane-fuse must apply `fuseHardening`".into());
    }
    if fuse_block.contains("storage.mounts") {
        return Err("terrane-fuse must not declare `storage.mounts`".into());
    }

    Ok(())
}

/// Ensures `terrane-cli` never depends on `terrane-compact` in Cargo or Bazel.
fn audit_cli_no_compactor_dep(cargo_toml: &str, bazel_build: &str) -> Result<(), String> {
    let mut in_deps = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps && (line.starts_with("terrane-compact") || line.contains("terrane-compact")) {
            return Err(
                "terrane-cli/Cargo.toml `[dependencies]` must NEVER depend on `terrane-compact`"
                    .into(),
            );
        }
    }

    let Some(deps_start) = bazel_build.find("CLI_DEPS = [") else {
        return Err("missing `CLI_DEPS = [` in terrane-cli/BUILD.bazel".into());
    };
    let rest = &bazel_build[deps_start..];
    let Some(deps_end) = rest.find(']') else {
        return Err("unclosed `CLI_DEPS` list in terrane-cli/BUILD.bazel".into());
    };
    let cli_deps_block = &rest[..=deps_end];
    if cli_deps_block.contains("terrane-compact") || cli_deps_block.contains("terrane_compact") {
        return Err("terrane-cli/BUILD.bazel `CLI_DEPS` must NEVER link `terrane_compact`".into());
    }

    Ok(())
}

#[test]
fn programs_lean_matches_program_table_and_nix_and_cli_isolation() {
    let root = repo_root();
    let lean_src = read_text(&root.join("formal/terrane/Terrane/Programs.lean"));
    let nix_src = read_text(&root.join("pkgs/tools/_terrane/module.nix"));
    let cli_cargo = read_text(&root.join("crates/terrane/terrane-cli/Cargo.toml"));
    let cli_bazel = read_text(&root.join("crates/terrane/terrane-cli/BUILD.bazel"));

    let lean_programs = match audit_lean_programs(&lean_src) {
        Ok(map) => map,
        Err(err) => panic!("Programs.lean capability audit failed: {err}"),
    };

    // Cross-check parsed Lean programs against `vectors/programs/table.expected.json`.
    let table = match load_program_table(&vectors_root()) {
        Ok(t) => t,
        Err(err) => panic!("failed to load program table: {err}"),
    };
    assert_eq!(
        lean_programs.len(),
        table.programs.len(),
        "Programs.lean count must match table.expected.json"
    );
    for entry in &table.programs {
        let Some(parsed) = lean_programs.get(&entry.name) else {
            panic!("table program `{}` missing from Programs.lean", entry.name);
        };
        let table_denied: BTreeSet<String> = entry.denied.iter().cloned().collect();
        assert_eq!(
            parsed.denied, table_denied,
            "denied capabilities mismatch for `{}` between Programs.lean and table.expected.json",
            entry.name
        );
    }

    if let Err(err) = audit_terrane_nix(&nix_src, &lean_programs) {
        panic!("pkgs/tools/_terrane/module.nix capability-isolation audit failed: {err}");
    }

    if let Err(err) = audit_cli_no_compactor_dep(&cli_cargo, &cli_bazel) {
        panic!("terrane-cli dependency-isolation audit failed: {err}");
    }
}

#[test]
fn capability_audit_fails_closed_on_regressions() {
    let root = repo_root();
    let lean_src = read_text(&root.join("formal/terrane/Terrane/Programs.lean"));
    let nix_src = read_text(&root.join("pkgs/tools/_terrane/module.nix"));
    let cli_cargo = read_text(&root.join("crates/terrane/terrane-cli/Cargo.toml"));
    let cli_bazel = read_text(&root.join("crates/terrane/terrane-cli/BUILD.bazel"));

    let lean_programs = match audit_lean_programs(&lean_src) {
        Ok(map) => map,
        Err(err) => panic!("baseline lean parse failed: {err}"),
    };

    // Negative control 1: removing bucket-mode EnvironmentFile uniqueness check.
    let shared_env_nix = nix_src.replace(
        "builtins.length (lib.unique activeBucketRoleEnvFiles)",
        "0 # removed uniqueness check",
    );
    assert!(
        audit_terrane_nix(&shared_env_nix, &lean_programs).is_err(),
        "audit MUST reject missing bucket-mode EnvironmentFile uniqueness check"
    );

    // Negative control 2: giving `terrane-cached` read-write access on `localStorePath`.
    let rw_cache_nix = nix_src.replacen(
        "              name = \"store\";\n              source = localStorePath;\n              access = \"read-only\";",
        "              name = \"store\";\n              source = localStorePath;\n              access = \"read-write\";",
        1,
    );
    assert_ne!(
        rw_cache_nix, nix_src,
        "negative control 2 must mutate Nix source"
    );
    assert!(
        audit_terrane_nix(&rw_cache_nix, &lean_programs).is_err(),
        "audit MUST reject read-write localStorePath mount on terrane-cached"
    );

    // Negative control 3: exposing `${localStorePath}/gc` to `terraned`.
    let exposed_gc_nix = nix_src.replacen("++ storeGcInaccessibleMount", "", 1);
    assert_ne!(
        exposed_gc_nix, nix_src,
        "negative control 3 must mutate Nix source"
    );
    assert!(
        audit_terrane_nix(&exposed_gc_nix, &lean_programs).is_err(),
        "audit MUST reject missing storeGcInaccessibleMount on gc/ state directory"
    );

    // Negative control 4: exposing `snapshotKeyFile` to `terraned`.
    let leaked_key_nix = nix_src.replace(
        "principal = identityOps.principal.effects.terraned.outputs.name;",
        "principal = identityOps.principal.effects.terraned.outputs.name;\n            leaked = cfg.compactor.snapshotKeyFile;",
    );
    assert_ne!(
        leaked_key_nix, nix_src,
        "negative control 4 must mutate Nix source"
    );
    assert!(
        audit_terrane_nix(&leaked_key_nix, &lean_programs).is_err(),
        "audit MUST reject exposing snapshotKeyFile to terraned"
    );

    // Negative control 5: linking `terrane-compact` into `terrane-cli/Cargo.toml`.
    let bad_cli_cargo = cli_cargo.replace(
        "terrane-gc.workspace = true",
        "terrane-gc.workspace = true\nterrane-compact.workspace = true",
    );
    assert!(
        audit_cli_no_compactor_dep(&bad_cli_cargo, &cli_bazel).is_err(),
        "audit MUST reject terrane-compact dependency in terrane-cli/Cargo.toml"
    );

    // Negative control 6: linking `terrane_compact` into `terrane-cli/BUILD.bazel`.
    let bad_cli_bazel = cli_bazel.replace(
        "\"//crates/terrane/terrane-gc:terrane_gc\",",
        "\"//crates/terrane/terrane-gc:terrane_gc\",\n    \"//crates/terrane/terrane-compact:terrane_compact\",",
    );
    assert!(
        audit_cli_no_compactor_dep(&cli_cargo, &bad_cli_bazel).is_err(),
        "audit MUST reject terrane_compact linkage in terrane-cli/BUILD.bazel"
    );
}
