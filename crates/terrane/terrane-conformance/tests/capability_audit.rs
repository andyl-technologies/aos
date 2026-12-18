//! Automated `Terrane.Programs` <-> `modules/services/terrane.nix` <->
//! `crates/terrane/` capability-isolation and SDK-boundary audit.
//!
//! Parses the authoritative Lean formal capability matrix in
//! `formal/terrane/Terrane/Programs.lean`, cross-checks it against
//! `formal/terrane/vectors/programs/table.expected.json`, and verifies that
//! `modules/services/terrane.nix`, `crates/terrane/*/{Cargo.toml,BUILD.bazel}`,
//! `crates/terrane/terrane-sdk/src/**`, and non-Terrane crate manifests enforce
//! every role-isolation and public-SDK boundary invariant:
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
//! 8. Non-Terrane boundary audit: every non-`testonly` production dependency in
//!    `Cargo.toml` and `BUILD.bazel` under `crates/` outside `crates/terrane/`
//!    may depend on Terrane exclusively through `terrane-sdk`
//!    (`//crates/terrane/terrane-sdk:...`, excluding `terrane_sdk_test_support`).
//! 9. `terrane-sdk` privileged-dependency denylist: `terrane-sdk` never depends
//!    on `terrane-compact`, `terrane-gc`, `terrane-host-model`, `terrane-seal`,
//!    `terrane-cached`, `terrane-fuse`, or `terraned`.
//! 10. `terrane-fuse` isolation audit: `terrane-fuse` depends strictly on
//!     `terrane_sdk_host_cache` (`default-features = false`, features limited
//!     to `host-cache`/`index`) and never pulls `tokio`, `reqwest`,
//!     `terrane-store`, `terrane-authz`, or `terrane_sdk_full`.
//! 11. Bazel visibility lockdown: every internal `crates/terrane/*/BUILD.bazel`
//!     (excluding `terrane-sdk/BUILD.bazel`) forbids `//visibility:public` on
//!     `default_visibility` and on `rust_library` targets, restricting
//!     `terrane-compact` to `compactor_only`, `terrane-gc` to `gc_only`, and
//!     all other internal crates to `terrane_internal`.
//! 12. `terrane-sdk` public API safety: `crates/terrane/terrane-sdk/src/` never
//!     re-exports internal `terrane_*` crates or exposes `issue_token_ed25519`,
//!     `FencedLease`, `OpenMode::ReadWrite`, `OpenMode::CreateSwap`, or
//!     `TypedStore::from_parts`.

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

/// Privileged daemon and host-model crates that `terrane-sdk` must NEVER pull
/// into its Cargo or Bazel dependency graph.
const SDK_PRIVILEGED_DENYLIST: &[&str] = &[
    "terrane-compact",
    "terrane-gc",
    "terrane-host-model",
    "terrane-seal",
    "terrane-cached",
    "terrane-fuse",
    "terraned",
];

/// Network, async runtime, and direct-store crates forbidden in `terrane-fuse`.
const FUSE_FORBIDDEN_DEPS: &[&str] = &["tokio", "reqwest", "terrane-store", "terrane-authz"];

/// Minimum number of internal (non-SDK) `crates/terrane/*/BUILD.bazel` files
/// that MUST be visited by the Bazel visibility lockdown audit.
const MIN_INTERNAL_TERRANE_CRATES: usize = 31;

/// Returns true when a Cargo.toml `[section]` header names a production
/// dependency table (`dependencies` or `build-dependencies`, including
/// target-specific tables and `[dependencies.<name>]` subtables).
fn cargo_prod_dep_subtable(section: &str) -> (bool, Option<&str>) {
    if section == "dependencies" || section == "build-dependencies" {
        return (true, None);
    }
    if let Some(sub) = section
        .strip_prefix("dependencies.")
        .or_else(|| section.strip_prefix("build-dependencies."))
    {
        return (true, Some(sub.split('.').next().unwrap_or(sub)));
    }
    if section.starts_with("target.") {
        if section.ends_with(".dependencies") || section.ends_with(".build-dependencies") {
            return (true, None);
        }
        if let Some((_, rest)) = section.split_once(".dependencies.") {
            return (true, Some(rest.split('.').next().unwrap_or(rest)));
        }
        if let Some((_, rest)) = section.split_once(".build-dependencies.") {
            return (true, Some(rest.split('.').next().unwrap_or(rest)));
        }
    }
    (false, None)
}

/// Parses production dependency entries `(key, value)` from a `Cargo.toml`
/// manifest, ignoring `[dev-dependencies]` and `#` line comments.
fn parse_cargo_prod_deps(cargo_toml: &str) -> Vec<(String, String)> {
    let clean = strip_nix_comments(cargo_toml);
    let mut deps = Vec::new();
    let mut in_prod = false;
    let mut active_subtable: Option<String> = None;
    let mut subtable_body = String::new();
    let mut pending_key: Option<String> = None;
    let mut pending_val = String::new();
    let mut brace_depth = 0usize;

    let flush_subtable =
        |sub: &mut Option<String>, body: &mut String, out: &mut Vec<(String, String)>| {
            if let Some(name) = sub.take() {
                out.push((name, std::mem::take(body)));
            }
        };

    for raw_line in clean.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if pending_key.is_none() && line.starts_with('[') && line.ends_with(']') {
            flush_subtable(&mut active_subtable, &mut subtable_body, &mut deps);
            let section = line[1..line.len() - 1].trim();
            let (prod, sub) = cargo_prod_dep_subtable(section);
            in_prod = prod;
            active_subtable = sub.map(str::to_owned);
            continue;
        }
        if !in_prod {
            continue;
        }
        if active_subtable.is_some() {
            subtable_body.push_str(line);
            subtable_body.push('\n');
            continue;
        }

        if pending_key.is_some() {
            pending_val.push(' ');
            pending_val.push_str(line);
            for ch in line.chars() {
                match ch {
                    '{' => brace_depth += 1,
                    '}' => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
            }
            if brace_depth == 0
                && let Some(key) = pending_key.take()
            {
                deps.push((key, std::mem::take(&mut pending_val)));
            }
            continue;
        }

        if let Some((lhs, rhs)) = line.split_once('=') {
            let raw_key = lhs.trim();
            let key = raw_key
                .split('.')
                .next()
                .unwrap_or(raw_key)
                .trim()
                .trim_matches('"')
                .to_owned();
            let val = rhs.trim();
            let mut depth = 0usize;
            for ch in val.chars() {
                match ch {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            if depth == 0 {
                deps.push((key, val.to_owned()));
            } else {
                pending_key = Some(key);
                pending_val = val.to_owned();
                brace_depth = depth;
            }
        }
    }

    flush_subtable(&mut active_subtable, &mut subtable_body, &mut deps);
    if let Some(key) = pending_key {
        deps.push((key, pending_val));
    }
    deps
}

/// Extracts quoted string literals (`"..."` or `'...'`) from comment-stripped
/// TOML or Starlark text.
fn extract_quoted_strings(src: &str) -> Vec<String> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == quote {
                    i += 1;
                    break;
                }
                buf.push(c as char);
                i += 1;
            }
            out.push(buf);
        } else {
            i += 1;
        }
    }
    out
}

/// Extracts a single `key = "value"` string value from a TOML inline table or
/// subtable snippet.
fn extract_toml_string_field(val: &str, field: &str) -> Option<String> {
    for part in val.split([',', '\n', '{', '}']) {
        let trimmed = part.trim();
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == field
        {
            let v = rhs.trim();
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Some(inner.to_owned());
            }
        }
    }
    None
}

/// Extracts every top-level statement in a comment-stripped Bazel `BUILD.bazel`
/// file along with its leading rule name (if it is a top-level call `rule(...)`).
fn split_bazel_top_level_stmts(clean: &str) -> Vec<(Option<String>, String)> {
    let bytes = clean.as_bytes();
    let mut stmts = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut depth = 0usize;
        let mut quote: Option<u8> = None;
        let mut escaped = false;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'\n' if depth == 0 => {
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }

        let stmt = clean[start..i].trim();
        if stmt.is_empty() {
            continue;
        }
        let rule_name = stmt
            .split_once('(')
            .map(|(head, _)| head.trim())
            .filter(|h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
            .map(str::to_owned);
        stmts.push((rule_name, stmt.to_owned()));
    }

    stmts
}

fn is_bazel_testonly_stmt(rule_name: Option<&str>, stmt: &str) -> bool {
    if matches!(
        rule_name,
        Some("rust_test" | "aos_rust_integration_test" | "aos_rust_doc_test" | "aos_rust_clippy")
    ) {
        return true;
    }
    // Check for explicit `testonly = True` attribute on any rule invocation.
    stmt.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact.starts_with("testonly=True") || compact.contains(",testonly=True")
    })
}

fn is_forbidden_non_sdk_terrane_crate(name: &str) -> bool {
    let norm = name.replace('_', "-");
    (norm == "terraned" || norm.starts_with("terrane-")) && norm != "terrane-sdk"
}

/// Audit 1a: verifies a non-Terrane `Cargo.toml` never depends on any
/// `terrane-*` crate (or `terraned`) other than `terrane-sdk` in production
/// dependencies.
fn audit_non_terrane_cargo_toml(label: &str, cargo_toml: &str) -> Result<(), String> {
    for (key, val) in parse_cargo_prod_deps(cargo_toml) {
        if is_forbidden_non_sdk_terrane_crate(&key) {
            return Err(format!(
                "{label}: non-Terrane production dependency `{key}` bypasses `terrane-sdk`"
            ));
        }
        if let Some(pkg) = extract_toml_string_field(&val, "package")
            && is_forbidden_non_sdk_terrane_crate(&pkg)
        {
            return Err(format!(
                "{label}: aliased production dependency `{key}` -> `{pkg}` bypasses `terrane-sdk`"
            ));
        }
        if let Some(path) = extract_toml_string_field(&val, "path")
            && path.contains("terrane/")
            && !path.ends_with("terrane/terrane-sdk")
        {
            return Err(format!(
                "{label}: production path dependency `{key}` (`{path}`) bypasses `terrane-sdk`"
            ));
        }
    }
    Ok(())
}

/// Audit 1b: verifies a non-Terrane `BUILD.bazel` never references any
/// `//crates/terrane/...` target other than `//crates/terrane/terrane-sdk:...`
/// (excluding `terrane_sdk_test_support`) from non-`testonly` production rules
/// or top-level dependency lists.
fn audit_non_terrane_bazel_build(label: &str, bazel_build: &str) -> Result<(), String> {
    let clean = strip_nix_comments(bazel_build);
    for (rule_name, stmt) in split_bazel_top_level_stmts(&clean) {
        if is_bazel_testonly_stmt(rule_name.as_deref(), &stmt) {
            continue;
        }
        for lit in extract_quoted_strings(&stmt) {
            if !lit.contains("//crates/terrane") {
                continue;
            }
            let Some(rest) = lit.strip_prefix("//crates/terrane/") else {
                return Err(format!(
                    "{label}: non-Terrane production target references `{lit}` outside `//crates/terrane/terrane-sdk:...`"
                ));
            };
            let Some(target) = rest.strip_prefix("terrane-sdk:") else {
                return Err(format!(
                    "{label}: non-Terrane production target references internal Terrane label `{lit}`"
                ));
            };
            if target == "terrane_sdk_test_support" {
                return Err(format!(
                    "{label}: non-testonly target must not link `{lit}`"
                ));
            }
        }
    }
    Ok(())
}

fn collect_files_recursive(
    dir: &Path,
    skip_subdir: Option<&Path>,
    predicate: &dyn Fn(&Path) -> bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory {}: {err}", dir.display()))?;
    let mut children = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in {}: {err}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        if let Some(skip) = skip_subdir
            && path == skip
        {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && matches!(name, "target" | ".git")
        {
            continue;
        }
        if path.is_dir() {
            collect_files_recursive(&path, skip_subdir, predicate, out)?;
        } else if predicate(&path) {
            out.push(path);
        }
    }
    Ok(())
}

/// Audit 1: scans every `Cargo.toml` and `BUILD.bazel` under `crates/` outside
/// `crates/terrane/` (excluding workspace root `crates/Cargo.toml`).
fn audit_non_terrane_boundary(crates_dir: &Path) -> Result<(), String> {
    let terrane_dir = crates_dir.join("terrane");
    let workspace_cargo = crates_dir.join("Cargo.toml");
    let mut manifests = Vec::new();
    collect_files_recursive(
        crates_dir,
        Some(&terrane_dir),
        &|p| {
            p != workspace_cargo
                && matches!(
                    p.file_name().and_then(|n| n.to_str()),
                    Some("Cargo.toml" | "BUILD.bazel")
                )
        },
        &mut manifests,
    )?;

    let mut seen_rel = BTreeSet::new();
    for path in &manifests {
        let rel = path
            .strip_prefix(crates_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        seen_rel.insert(rel.clone());
        let text = read_text(path);
        if path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
            audit_non_terrane_cargo_toml(&rel, &text)?;
        } else {
            audit_non_terrane_bazel_build(&rel, &text)?;
        }
    }

    // Fail closed if the known non-Terrane SDK consumers were not present in
    // the audited file set (guards against miswired Bazel runfiles).
    for required in [
        "sandbox/aos-sandbox/Cargo.toml",
        "sandbox/aos-sandbox/BUILD.bazel",
        "sandbox/aos-build-broker/Cargo.toml",
        "sandbox/aos-build-broker/BUILD.bazel",
    ] {
        if !seen_rel.contains(required) {
            return Err(format!(
                "non-Terrane boundary audit did not visit required manifest `crates/{required}`"
            ));
        }
    }

    Ok(())
}

/// Audit 2: verifies `crates/terrane/terrane-sdk/{Cargo.toml,BUILD.bazel}`
/// never depends on privileged daemon or host-model crates.
fn audit_sdk_no_privileged_deps(sdk_cargo: &str, sdk_bazel: &str) -> Result<(), String> {
    let clean_cargo = strip_nix_comments(sdk_cargo);
    for forbidden in SDK_PRIVILEGED_DENYLIST {
        let underscore = forbidden.replace('-', "_");
        for line in clean_cargo.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if contains_ident_token(trimmed, forbidden)
                || contains_ident_token(trimmed, &underscore)
            {
                return Err(format!(
                    "terrane-sdk/Cargo.toml must NEVER depend on privileged crate `{forbidden}` (matched `{trimmed}`)"
                ));
            }
        }
    }

    let clean_bazel = strip_nix_comments(sdk_bazel);
    for lit in extract_quoted_strings(&clean_bazel) {
        for forbidden in SDK_PRIVILEGED_DENYLIST {
            let underscore = forbidden.replace('-', "_");
            if contains_ident_token(&lit, forbidden) || contains_ident_token(&lit, &underscore) {
                return Err(format!(
                    "terrane-sdk/BUILD.bazel must NEVER depend on privileged crate `{forbidden}` (matched `{lit}`)"
                ));
            }
        }
    }

    Ok(())
}

/// Returns true when `needle` appears in `haystack` bounded by non-identifier
/// characters (where `-` and `_` count as identifier characters so
/// `terrane-compact` does not match a hypothetical substring inside another name).
fn contains_ident_token(haystack: &str, needle: &str) -> bool {
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut offset = 0usize;
    while let Some(pos) = haystack[offset..].find(needle) {
        let abs = offset + pos;
        let left_ok = abs == 0 || !is_ident(bytes[abs - 1]);
        let right_ok = abs + nlen == bytes.len() || !is_ident(bytes[abs + nlen]);
        if left_ok && right_ok {
            return true;
        }
        offset = abs + nlen;
    }
    false
}

/// Audit 3: verifies `crates/terrane/terrane-fuse/{Cargo.toml,BUILD.bazel}`
/// depends strictly on `terrane_sdk_host_cache` (`default-features = false`,
/// features limited to `host-cache`/`index`) and never pulls `tokio`,
/// `reqwest`, `terrane-store`, `terrane-authz`, or `terrane_sdk_full`.
fn audit_fuse_isolation(fuse_cargo: &str, fuse_bazel: &str) -> Result<(), String> {
    let prod_deps = parse_cargo_prod_deps(fuse_cargo);
    let mut saw_sdk = false;

    for (key, val) in &prod_deps {
        let pkg_name = extract_toml_string_field(val, "package").unwrap_or_else(|| key.clone());
        let norm = pkg_name.replace('_', "-");
        if FUSE_FORBIDDEN_DEPS.contains(&norm.as_str()) {
            return Err(format!(
                "terrane-fuse/Cargo.toml must NEVER depend on `{norm}`"
            ));
        }

        if norm == "terrane-sdk" {
            saw_sdk = true;
            let compact: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.contains("default-features=false") {
                return Err(
                    "terrane-fuse/Cargo.toml `terrane-sdk` dependency MUST set `default-features = false`"
                        .into(),
                );
            }
            let Some(feat_bracket) = extract_bracket_attr(val, "features") else {
                return Err(
                    "terrane-fuse/Cargo.toml `terrane-sdk` dependency MUST declare explicit `features = [...]`"
                        .into(),
                );
            };
            let features = extract_quoted_strings(feat_bracket);
            if features.is_empty() {
                return Err(
                    "terrane-fuse/Cargo.toml `terrane-sdk` `features` must not be empty".into(),
                );
            }
            for feat in &features {
                if !matches!(feat.as_str(), "host-cache" | "index") {
                    return Err(format!(
                        "terrane-fuse/Cargo.toml `terrane-sdk` feature `{feat}` is forbidden (only `host-cache` and `index` are permitted)"
                    ));
                }
            }
        }
    }

    if !saw_sdk {
        return Err("terrane-fuse/Cargo.toml must depend on `terrane-sdk`".into());
    }

    let clean_bazel = strip_nix_comments(fuse_bazel);
    let mut saw_host_cache_target = false;
    for (rule_name, stmt) in split_bazel_top_level_stmts(&clean_bazel) {
        if is_bazel_testonly_stmt(rule_name.as_deref(), &stmt) {
            continue;
        }
        for lit in extract_quoted_strings(&stmt) {
            if lit.starts_with("//crates/terrane/terrane-sdk") {
                if lit == "//crates/terrane/terrane-sdk:terrane_sdk_host_cache" {
                    saw_host_cache_target = true;
                } else {
                    return Err(format!(
                        "terrane-fuse/BUILD.bazel must depend ONLY on `//crates/terrane/terrane-sdk:terrane_sdk_host_cache`, found `{lit}`"
                    ));
                }
            }
            for forbidden in FUSE_FORBIDDEN_DEPS {
                let underscore = forbidden.replace('-', "_");
                if contains_ident_token(&lit, forbidden) || contains_ident_token(&lit, &underscore)
                {
                    return Err(format!(
                        "terrane-fuse/BUILD.bazel must NEVER depend on `{forbidden}` (matched `{lit}`)"
                    ));
                }
            }
            if contains_ident_token(&lit, "terrane_sdk_full") {
                return Err(
                    "terrane-fuse/BUILD.bazel must NEVER depend on `terrane_sdk_full`".into(),
                );
            }
        }
    }

    if !saw_host_cache_target {
        return Err(
            "terrane-fuse/BUILD.bazel must depend on `//crates/terrane/terrane-sdk:terrane_sdk_host_cache`"
                .into(),
        );
    }

    Ok(())
}

/// Audit 4a: verifies a single `crates/terrane/<crate>/BUILD.bazel` obeys the
/// Bazel visibility lockdown policy.
fn audit_terrane_bazel_visibility(crate_name: &str, bazel_build: &str) -> Result<(), String> {
    let clean = strip_nix_comments(bazel_build);
    let stmts = split_bazel_top_level_stmts(&clean);

    let pkg_stmt = stmts
        .iter()
        .find(|(rule, _)| rule.as_deref() == Some("package"))
        .map(|(_, s)| s.as_str())
        .ok_or_else(|| format!("crates/terrane/{crate_name}/BUILD.bazel missing `package(...)`"))?;

    let vis_bracket = extract_bracket_attr(pkg_stmt, "default_visibility").ok_or_else(|| {
        format!("crates/terrane/{crate_name}/BUILD.bazel missing `default_visibility = [...]`")
    })?;
    let vis_entries = extract_quoted_strings(vis_bracket);

    if crate_name == "terrane-sdk" {
        if vis_entries != vec!["//visibility:public"] {
            return Err(format!(
                "crates/terrane/terrane-sdk/BUILD.bazel must keep `default_visibility = [\"//visibility:public\"]`, found {vis_entries:?}"
            ));
        }
        return Ok(());
    }

    if vis_entries.iter().any(|v| v == "//visibility:public") {
        return Err(format!(
            "crates/terrane/{crate_name}/BUILD.bazel must NEVER use `//visibility:public` in `default_visibility`"
        ));
    }

    let expected_group = match crate_name {
        "terrane-compact" => "//crates/terrane:compactor_only",
        "terrane-gc" => "//crates/terrane:gc_only",
        _ => "//crates/terrane:terrane_internal",
    };
    if vis_entries != vec![expected_group] {
        return Err(format!(
            "crates/terrane/{crate_name}/BUILD.bazel must set `default_visibility = [\"{expected_group}\"]`, found {vis_entries:?}"
        ));
    }

    // No internal `rust_library` or `rust_shared_library` target may bypass
    // package lockdown with `visibility = ["//visibility:public"]`.
    for (rule, stmt) in &stmts {
        if matches!(
            rule.as_deref(),
            Some("rust_library" | "rust_shared_library")
        ) && let Some(target_vis) = extract_bracket_attr(stmt, "visibility")
            && extract_quoted_strings(target_vis)
                .iter()
                .any(|v| v == "//visibility:public")
        {
            return Err(format!(
                "crates/terrane/{crate_name}/BUILD.bazel internal Rust library target must NEVER declare `//visibility:public`"
            ));
        }
    }

    Ok(())
}

/// Audit 4: scans every `crates/terrane/*/BUILD.bazel` for Bazel visibility
/// lockdown.
fn audit_all_terrane_visibility(terrane_dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(terrane_dir)
        .map_err(|err| format!("failed to read {}: {err}", terrane_dir.display()))?;
    let mut subdirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to read dir entry: {err}"))?;
        let path = entry.path();
        if path.is_dir() && path.join("BUILD.bazel").is_file() {
            subdirs.push(path);
        }
    }
    subdirs.sort();

    let mut internal_count = 0usize;
    let mut saw_sdk = false;
    for dir in subdirs {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let build_text = read_text(&dir.join("BUILD.bazel"));
        audit_terrane_bazel_visibility(name, &build_text)?;
        if name == "terrane-sdk" {
            saw_sdk = true;
        } else {
            internal_count += 1;
        }
    }

    if !saw_sdk {
        return Err(
            "Bazel visibility audit did not visit `crates/terrane/terrane-sdk/BUILD.bazel`".into(),
        );
    }
    if internal_count < MIN_INTERNAL_TERRANE_CRATES {
        return Err(format!(
            "Bazel visibility audit visited only {internal_count} internal crates (expected at least {MIN_INTERNAL_TERRANE_CRATES})"
        ));
    }

    Ok(())
}

/// Strips Rust `//` line comments and nested `/* ... */` block comments while
/// preserving string literals so doc comments cannot false-positive or mask
/// public API violations.
fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // Line comment.
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment.
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal `r"..."` or `r#"..."#`.
        if bytes[i] == b'r' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                let prev_is_ident =
                    i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if !prev_is_ident {
                    out.push_str(&src[i..=j]);
                    i = j + 1;
                    while i < bytes.len() {
                        let ch = src[i..].chars().next().unwrap_or('\0');
                        out.push(ch);
                        i += ch.len_utf8();
                        if ch == '"' {
                            let mut matched = 0usize;
                            while matched < hashes
                                && i + matched < bytes.len()
                                && bytes[i + matched] == b'#'
                            {
                                matched += 1;
                            }
                            if matched == hashes {
                                for _ in 0..hashes {
                                    out.push('#');
                                }
                                i += hashes;
                                break;
                            }
                        }
                    }
                    continue;
                }
            }
        }
        // Normal double-quoted string literal.
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < bytes.len() {
                    let esc = src[i..].chars().next().unwrap_or('\0');
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Audit 5a: checks a single `terrane-sdk/src/**/*.rs` file for forbidden
/// public re-exports and privileged internal symbols.
fn audit_sdk_source_safety(rel_path: &str, rs_src: &str) -> Result<(), String> {
    let clean = strip_rust_comments(rs_src);

    // 1. Symbols that must never appear in `terrane-sdk` source code at all.
    for forbidden in [
        "FencedLease",
        "OpenMode::ReadWrite",
        "OpenMode::CreateSwap",
        "TypedStore::from_parts",
    ] {
        if clean.contains(forbidden) {
            return Err(format!(
                "terrane-sdk/src/{rel_path}: forbidden privileged symbol `{forbidden}`"
            ));
        }
    }

    // 2. Inspect every statement delimited by `;` or `{` for public re-exports
    //    or public definitions of forbidden items.
    for raw_stmt in clean.split([';', '{']) {
        let normalized: String = raw_stmt.split_whitespace().collect::<Vec<_>>().join(" ");

        if let Some(after_pub_use) = normalized.strip_prefix("pub use ") {
            if after_pub_use.starts_with("terrane_") || after_pub_use.starts_with("::terrane_") {
                return Err(format!(
                    "terrane-sdk/src/{rel_path}: forbidden public re-export of internal crate (`pub use {after_pub_use}`)"
                ));
            }
            if contains_ident_token(after_pub_use, "issue_token_ed25519") {
                return Err(format!(
                    "terrane-sdk/src/{rel_path}: forbidden public re-export of `issue_token_ed25519`"
                ));
            }
        }

        if let Some(after_extern) = normalized.strip_prefix("pub extern crate ")
            && after_extern.starts_with("terrane_")
        {
            return Err(format!(
                "terrane-sdk/src/{rel_path}: forbidden `pub extern crate {after_extern}`"
            ));
        }

        if normalized.starts_with("pub fn issue_token_ed25519")
            || normalized.starts_with("pub async fn issue_token_ed25519")
        {
            return Err(format!(
                "terrane-sdk/src/{rel_path}: forbidden public function `issue_token_ed25519`"
            ));
        }
    }

    Ok(())
}

/// Audit 5: scans all `.rs` files under `crates/terrane/terrane-sdk/src/`.
fn audit_sdk_public_api_safety(sdk_src_dir: &Path) -> Result<(), String> {
    let mut rs_files = Vec::new();
    collect_files_recursive(
        sdk_src_dir,
        None,
        &|p| p.extension().and_then(|e| e.to_str()) == Some("rs"),
        &mut rs_files,
    )?;

    let mut saw_lib = false;
    for path in &rs_files {
        let rel = path
            .strip_prefix(sdk_src_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "lib.rs" {
            saw_lib = true;
        }
        let text = read_text(path);
        audit_sdk_source_safety(&rel, &text)?;
    }

    if !saw_lib || rs_files.len() < 10 {
        return Err(format!(
            "terrane-sdk public API audit visited insufficient source files (saw_lib={saw_lib}, count={})",
            rs_files.len()
        ));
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
fn sdk_boundary_visibility_and_isolation_audits_pass() {
    let root = repo_root();

    if let Err(err) = audit_non_terrane_boundary(&root.join("crates")) {
        panic!("non-Terrane boundary audit failed: {err}");
    }

    let sdk_cargo = read_text(&root.join("crates/terrane/terrane-sdk/Cargo.toml"));
    let sdk_bazel = read_text(&root.join("crates/terrane/terrane-sdk/BUILD.bazel"));
    if let Err(err) = audit_sdk_no_privileged_deps(&sdk_cargo, &sdk_bazel) {
        panic!("terrane-sdk privileged-dependency audit failed: {err}");
    }

    let fuse_cargo = read_text(&root.join("crates/terrane/terrane-fuse/Cargo.toml"));
    let fuse_bazel = read_text(&root.join("crates/terrane/terrane-fuse/BUILD.bazel"));
    if let Err(err) = audit_fuse_isolation(&fuse_cargo, &fuse_bazel) {
        panic!("terrane-fuse isolation audit failed: {err}");
    }

    if let Err(err) = audit_all_terrane_visibility(&root.join("crates/terrane")) {
        panic!("Bazel visibility lockdown audit failed: {err}");
    }

    if let Err(err) = audit_sdk_public_api_safety(&root.join("crates/terrane/terrane-sdk/src")) {
        panic!("terrane-sdk public API safety audit failed: {err}");
    }
}

#[test]
fn capability_audit_fails_closed_on_regressions() {
    let root = repo_root();
    let lean_src = read_text(&root.join("formal/terrane/Terrane/Programs.lean"));
    let nix_src = read_text(&root.join("pkgs/tools/_terrane/module.nix"));
    let cli_cargo = read_text(&root.join("crates/terrane/terrane-cli/Cargo.toml"));
    let cli_bazel = read_text(&root.join("crates/terrane/terrane-cli/BUILD.bazel"));
    let sdk_cargo = read_text(&root.join("crates/terrane/terrane-sdk/Cargo.toml"));
    let sdk_bazel = read_text(&root.join("crates/terrane/terrane-sdk/BUILD.bazel"));
    let fuse_cargo = read_text(&root.join("crates/terrane/terrane-fuse/Cargo.toml"));
    let fuse_bazel = read_text(&root.join("crates/terrane/terrane-fuse/BUILD.bazel"));
    let sandbox_cargo = read_text(&root.join("crates/sandbox/aos-sandbox/Cargo.toml"));
    let sandbox_bazel = read_text(&root.join("crates/sandbox/aos-sandbox/BUILD.bazel"));
    let store_bazel = read_text(&root.join("crates/terrane/terrane-store/BUILD.bazel"));
    let compact_bazel = read_text(&root.join("crates/terrane/terrane-compact/BUILD.bazel"));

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

    // Negative control 7: non-Terrane crate depending directly on `terrane-store` in Cargo or Bazel.
    let bad_sandbox_cargo = sandbox_cargo.replace(
        "[dependencies]",
        "[dependencies]\nterrane-store.workspace = true",
    );
    assert!(
        audit_non_terrane_cargo_toml("sandbox/aos-sandbox/Cargo.toml", &bad_sandbox_cargo).is_err(),
        "audit MUST reject non-SDK Terrane production dependency in non-Terrane Cargo.toml"
    );
    let aliased_sandbox_cargo = sandbox_cargo.replace(
        "[dependencies]",
        "[dependencies]\ninternal_store = { package = \"terrane-store\", path = \"../../terrane/terrane-store\" }",
    );
    assert!(
        audit_non_terrane_cargo_toml("sandbox/aos-sandbox/Cargo.toml", &aliased_sandbox_cargo)
            .is_err(),
        "audit MUST reject aliased non-SDK Terrane dependency in non-Terrane Cargo.toml"
    );
    let bad_sandbox_bazel = sandbox_bazel.replace(
        "\"//crates/terrane/terrane-sdk:terrane_sdk_local\",",
        "\"//crates/terrane/terrane-sdk:terrane_sdk_local\",\n    \"//crates/terrane/terrane-store:terrane_store\",",
    );
    assert!(
        audit_non_terrane_bazel_build("sandbox/aos-sandbox/BUILD.bazel", &bad_sandbox_bazel)
            .is_err(),
        "audit MUST reject internal Terrane Bazel dependency in non-Terrane BUILD.bazel"
    );
    let test_support_in_prod = sandbox_bazel.replace(
        "\"//crates/terrane/terrane-sdk:terrane_sdk_local\",",
        "\"//crates/terrane/terrane-sdk:terrane_sdk_test_support\",",
    );
    assert!(
        audit_non_terrane_bazel_build("sandbox/aos-sandbox/BUILD.bazel", &test_support_in_prod)
            .is_err(),
        "audit MUST reject terrane_sdk_test_support in non-testonly BUILD.bazel target"
    );
    // Positive control: `testonly = True` rule and `[dev-dependencies]` remain allowed.
    let dev_dep_cargo =
        format!("{sandbox_cargo}\n[dev-dependencies]\nterrane-store.workspace = true\n");
    assert!(
        audit_non_terrane_cargo_toml("sandbox/aos-sandbox/Cargo.toml", &dev_dep_cargo).is_ok(),
        "audit should permit dev-dependencies in non-Terrane Cargo.toml"
    );
    let testonly_bazel = format!(
        "{sandbox_bazel}\nrust_library(\n    name = \"helper\",\n    testonly = True,\n    deps = [\"//crates/terrane/terrane-sdk:terrane_sdk_test_support\"],\n)\n"
    );
    assert!(
        audit_non_terrane_bazel_build("sandbox/aos-sandbox/BUILD.bazel", &testonly_bazel).is_ok(),
        "audit should permit testonly = True targets"
    );

    // Negative control 8: privileged dependencies inside `terrane-sdk`.
    for forbidden in SDK_PRIVILEGED_DENYLIST {
        let bad_sdk_cargo = format!("{sdk_cargo}\n{forbidden}.workspace = true\n");
        assert!(
            audit_sdk_no_privileged_deps(&bad_sdk_cargo, &sdk_bazel).is_err(),
            "audit MUST reject privileged Cargo dep `{forbidden}` in terrane-sdk"
        );
        let target = forbidden.replace('-', "_");
        let bad_sdk_bazel = sdk_bazel.replace(
            "\"//crates/terrane/terrane-core:terrane_core\",",
            &format!(
                "\"//crates/terrane/terrane-core:terrane_core\",\n    \"//crates/terrane/{forbidden}:{target}\","
            ),
        );
        assert!(
            audit_sdk_no_privileged_deps(&sdk_cargo, &bad_sdk_bazel).is_err(),
            "audit MUST reject privileged Bazel dep `{forbidden}` in terrane-sdk"
        );
    }

    // Negative control 9: `terrane-fuse` isolation regressions.
    let fuse_default_feats = fuse_cargo.replace("default-features = false, ", "");
    assert!(
        audit_fuse_isolation(&fuse_default_feats, &fuse_bazel).is_err(),
        "audit MUST reject terrane-fuse omitting `default-features = false` on terrane-sdk"
    );
    let fuse_gateway_feat = fuse_cargo.replace(
        "features = [\"host-cache\", \"index\"]",
        "features = [\"host-cache\", \"index\", \"gateway\"]",
    );
    assert!(
        audit_fuse_isolation(&fuse_gateway_feat, &fuse_bazel).is_err(),
        "audit MUST reject `gateway` feature on terrane-fuse's terrane-sdk dependency"
    );
    let fuse_with_tokio =
        fuse_cargo.replace("[dependencies]", "[dependencies]\ntokio.workspace = true");
    assert!(
        audit_fuse_isolation(&fuse_with_tokio, &fuse_bazel).is_err(),
        "audit MUST reject `tokio` in terrane-fuse/Cargo.toml"
    );
    let fuse_with_full_sdk = fuse_bazel.replace(
        "//crates/terrane/terrane-sdk:terrane_sdk_host_cache",
        "//crates/terrane/terrane-sdk:terrane_sdk_full",
    );
    assert!(
        audit_fuse_isolation(&fuse_cargo, &fuse_with_full_sdk).is_err(),
        "audit MUST reject `terrane_sdk_full` in terrane-fuse/BUILD.bazel"
    );
    let fuse_with_authz = fuse_bazel.replace(
        "\"//crates/terrane/terrane-core:terrane_core\",",
        "\"//crates/terrane/terrane-core:terrane_core\",\n    \"//crates/terrane/terrane-authz:terrane_authz\",",
    );
    assert!(
        audit_fuse_isolation(&fuse_cargo, &fuse_with_authz).is_err(),
        "audit MUST reject `terrane_authz` in terrane-fuse/BUILD.bazel"
    );

    // Negative control 10: Bazel visibility lockdown regressions.
    let public_store_bazel = store_bazel.replace(
        "\"//crates/terrane:terrane_internal\"",
        "\"//visibility:public\"",
    );
    assert!(
        audit_terrane_bazel_visibility("terrane-store", &public_store_bazel).is_err(),
        "audit MUST reject `//visibility:public` on internal Terrane BUILD.bazel"
    );
    let public_lib_override = store_bazel.replace(
        "crate_name = \"terrane_store\",",
        "crate_name = \"terrane_store\",\n    visibility = [\"//visibility:public\"],",
    );
    assert!(
        audit_terrane_bazel_visibility("terrane-store", &public_lib_override).is_err(),
        "audit MUST reject `visibility = [\"//visibility:public\"]` override on internal rust_library"
    );
    let widened_compact = compact_bazel.replace(
        "\"//crates/terrane:compactor_only\"",
        "\"//crates/terrane:terrane_internal\"",
    );
    assert!(
        audit_terrane_bazel_visibility("terrane-compact", &widened_compact).is_err(),
        "audit MUST reject widening terrane-compact beyond `compactor_only`"
    );

    // Negative control 11: `terrane-sdk` public API safety regressions.
    for (case, snippet) in [
        ("pub use terrane_*", "pub use terrane_store::TypedStore;\n"),
        ("pub use ::terrane_*", "pub use ::terrane_core::BlobId;\n"),
        (
            "pub use issue_token_ed25519",
            "pub use crate::types::crypto::issue_token_ed25519;\n",
        ),
        (
            "pub fn issue_token_ed25519",
            "pub fn issue_token_ed25519() {}\n",
        ),
        ("FencedLease", "let _lease: FencedLease<()>;\n"),
        ("OpenMode::ReadWrite", "let _m = OpenMode::ReadWrite;\n"),
        ("OpenMode::CreateSwap", "let _m = OpenMode::CreateSwap;\n"),
        (
            "TypedStore::from_parts",
            "let _s = TypedStore::from_parts(a, b);\n",
        ),
    ] {
        assert!(
            audit_sdk_source_safety("synthetic.rs", snippet).is_err(),
            "audit MUST reject `{case}` in terrane-sdk/src/"
        );
    }
    // Positive control: comments mentioning forbidden terms and private
    // `use terrane_authz::token::issue_token_ed25519;` remain allowed.
    let safe_snippet = "// Never expose FencedLease, OpenMode::ReadWrite, or pub use terrane_store::*;\nuse terrane_authz::token::issue_token_ed25519;\npub(crate) fn helper() {}\n";
    assert!(
        audit_sdk_source_safety("safe.rs", safe_snippet).is_ok(),
        "audit should allow doc comments and private internal imports"
    );
}
