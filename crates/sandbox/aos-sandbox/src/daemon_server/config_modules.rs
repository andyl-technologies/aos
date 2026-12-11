//! Host-layered Nix configuration module parsing, atomic persistence, and copying.
//!
//! Host-layered modules are validated against canonical bounds from
//! [`aos_sandbox_core::spec`] and staged under
//! `/var/lib/aos-sandbox/sandboxes/<id>/config/` for read-only mounting at
//! `/run/host/config` inside the container.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aos_sandbox_core::layout::{Item, sandbox_dir};
use aos_sandbox_core::spec::{
    MAX_CONFIG_MODULE_BYTES, MAX_CONFIG_MODULES, valid_config_module_name,
};
use serde_json::Value;

/// Parses and validates an optional `config_modules` array from a `create` or
/// `configure` request.
pub(crate) fn parse_config_modules(
    raw: Option<&Value>,
) -> Result<Option<Vec<(String, String)>>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let arr = val
        .as_array()
        .ok_or_else(|| "config_modules must be an array".to_string())?;
    if arr.len() > MAX_CONFIG_MODULES {
        return Err(format!(
            "too many config_modules (max {MAX_CONFIG_MODULES})"
        ));
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "config module missing name".to_string())?;
        let content = entry
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "config module missing content".to_string())?;
        if !valid_config_module_name(name) {
            return Err(format!("invalid config module name `{name}`"));
        }
        if content.len() > MAX_CONFIG_MODULE_BYTES || content.contains('\0') {
            return Err(format!("invalid config module content for `{name}`"));
        }
        if !seen.insert(name.to_string()) {
            return Err(format!("duplicate config module `{name}`"));
        }
        out.push((name.to_string(), content.to_string()));
    }

    Ok(Some(out))
}

/// Atomically writes host-layered Nix configuration modules under
/// `/var/lib/aos-sandbox/sandboxes/<id>/config/` (`0755`, files `0644`).
///
/// Always swaps in a fresh `0755` directory (even when `modules` is empty) so
/// `aos-sbx-rootfs config-sync` always has a clean directory inode to mount.
pub(crate) fn write_config_modules(id: u64, modules: &[(String, String)]) -> io::Result<()> {
    let target = PathBuf::from(Item::Config.path(id));
    let staging = PathBuf::from(sandbox_dir(id)).join(".config.staging");
    let backup = PathBuf::from(sandbox_dir(id)).join(".config.old");
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    if backup.exists() {
        fs::remove_dir_all(&backup)?;
    }
    fs::create_dir_all(&staging)?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;

    for (name, content) in modules {
        let dest = staging.join(name);
        fs::write(&dest, content.as_bytes())?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    }

    let had_target = target.exists();
    if had_target {
        fs::rename(&target, &backup)?;
    }
    if let Err(err) = fs::rename(&staging, &target) {
        if had_target {
            let _ = fs::rename(&backup, &target);
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    if had_target {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// Lists sorted host-layered `.nix` module filenames staged for sandbox `id`.
pub(crate) fn list_config_modules(id: u64) -> Vec<String> {
    let dir = PathBuf::from(Item::Config.path(id));
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let ft = e.file_type().ok()?;
            if !ft.is_file() {
                return None;
            }
            let name = e.file_name().into_string().ok()?;
            if name.ends_with(".nix") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

/// Copies host-layered Nix config modules from `parent_id` to `child_id` on
/// same-owner fork.
pub(crate) fn copy_config_modules(parent_id: u64, child_id: u64) -> io::Result<()> {
    let names = list_config_modules(parent_id);
    if names.is_empty() {
        return Ok(());
    }
    let src_dir = PathBuf::from(Item::Config.path(parent_id));
    let mut modules = Vec::with_capacity(names.len());
    for name in names {
        let content = fs::read_to_string(src_dir.join(&name))?;
        modules.push((name, content));
    }
    write_config_modules(child_id, &modules)
}
