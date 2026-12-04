//! Env-var bindings to propagate to `nix-store` / `nix-build` /
//! `nix-instantiate` subprocesses so they operate on the AOS_ROOT-
//! rooted store rather than the canonical `/nix/store`.
//!
//! Vanilla Nix looks at `NIX_STORE_DIR`, `NIX_STATE_DIR`, and `NIX_LOG_DIR` to
//! locate the store layout (binaries under `<NIX_STORE_DIR>/<hash>-<name>`,
//! the ValidPaths DB under `<NIX_STATE_DIR>/nix/db/db.sqlite`, and build logs
//! under `<NIX_LOG_DIR>`).
//! AOS uses a single `AOS_ROOT` knob with the convention:
//!
//! ```text
//! <AOS_ROOT>/store/      -> NIX_STORE_DIR
//! <AOS_ROOT>/var/nix/    -> NIX_STATE_DIR
//! <AOS_ROOT>/var/nix/log/nix -> NIX_LOG_DIR
//! ```
//!
//! Tests and advanced tooling may override any derived value with
//! `AOS_NIX_STORE_DIR`, `AOS_NIX_STATE_DIR`, or `AOS_NIX_LOG_DIR`. This is
//! useful when a client and server need separate ValidPaths databases for the
//! same store directory.
//!
//! Mirrors `aos_build_server::aos_root()`'s reading of the same env var, but
//! lives in `aos-nix` so the CLI side (`aos-nix-cache`, `aos-cli`) doesn't
//! pull in `aos-build-server` as a dependency.

use std::path::Path;
use std::process::Command;

/// Returns the active Nix store directory path without a trailing slash.
///
/// Resolves in order:
/// 1. `AOS_NIX_STORE_DIR` (when set and non-empty),
/// 2. `<AOS_ROOT>/store` (when `AOS_ROOT` is set and non-empty),
/// 3. `NIX_STORE_DIR` (when set and non-empty),
/// 4. `/nix/store`.
pub fn store_dir() -> String {
    if let Ok(explicit) = std::env::var("AOS_NIX_STORE_DIR") {
        let trimmed = explicit.trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(root) = std::env::var("AOS_ROOT") {
        let trimmed = root.trim_end_matches('/');
        if !trimmed.is_empty() {
            return format!("{trimmed}/store");
        }
    }
    if let Ok(nix_store) = std::env::var("NIX_STORE_DIR") {
        let trimmed = nix_store.trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "/nix/store".to_owned()
}

/// Returns the Nix store/state env bindings derived from `AOS_ROOT`.
///
/// Produces `NIX_STORE_DIR`, `NIX_STATE_DIR`, and `NIX_LOG_DIR` pairs pointing
/// at `<AOS_ROOT>/store`, `<AOS_ROOT>/var/nix`, and
/// `<AOS_ROOT>/var/nix/log/nix` (a trailing slash on the root is normalised
/// away). Values can be overridden explicitly with `AOS_NIX_STORE_DIR`,
/// `AOS_NIX_STATE_DIR`, or `AOS_NIX_LOG_DIR`.
///
/// Returns an empty `Vec` when `AOS_ROOT` is unset — callers can
/// unconditionally chain `.envs(aos_nix_env())` on a
/// `std::process::Command` without branching on the env-var presence
/// themselves.
pub fn aos_nix_env() -> Vec<(&'static str, String)> {
    let Ok(root) = std::env::var("AOS_ROOT") else {
        return Vec::new();
    };
    let root = root.trim_end_matches('/');
    let store_dir = std::env::var("AOS_NIX_STORE_DIR").unwrap_or_else(|_| format!("{root}/store"));
    let state_dir =
        std::env::var("AOS_NIX_STATE_DIR").unwrap_or_else(|_| format!("{root}/var/nix"));
    let log_dir =
        std::env::var("AOS_NIX_LOG_DIR").unwrap_or_else(|_| format!("{root}/var/nix/log/nix"));
    vec![
        ("NIX_STORE_DIR", store_dir),
        ("NIX_STATE_DIR", state_dir),
        ("NIX_LOG_DIR", log_dir),
    ]
}

/// Routes a management subprocess to the explicit evaluator store or the AOS root.
///
/// The evaluator's isolated store takes precedence over `AOS_ROOT`, which may
/// name a different host state directory during configuration evaluation.
///
/// # Errors
///
/// Returns an error when `AOS_NIX_EVAL_STORE` does not name an isolated
/// absolute local-root store.
pub fn configure_aos_nix_store(command: &mut Command) -> anyhow::Result<()> {
    if let Some(eval_store) = std::env::var_os("AOS_NIX_EVAL_STORE") {
        validate_evaluator_store(&eval_store)?;
        command
            .arg("--store")
            .arg(eval_store)
            .env_remove("NIX_REMOTE")
            .env_remove("NIX_STORE_DIR")
            .env_remove("NIX_STATE_DIR")
            .env_remove("NIX_LOG_DIR");
    } else {
        command.envs(aos_management_nix_env());
    }

    Ok(())
}

/// Restricts evaluator stores to isolated roots with canonical store names.
fn validate_evaluator_store(store: &std::ffi::OsStr) -> anyhow::Result<()> {
    let uri = store.to_str().ok_or_else(|| {
        anyhow::anyhow!("AOS_NIX_EVAL_STORE must be a UTF-8 local-root store URI")
    })?;
    let root = uri.strip_prefix("local?root=").ok_or_else(|| {
        anyhow::anyhow!("AOS_NIX_EVAL_STORE must select an explicit local-root store")
    })?;
    let path = Path::new(root);
    let safe_components = path.components().all(|component| {
        matches!(
            component,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )
    });
    anyhow::ensure!(
        path.is_absolute()
            && path != Path::new("/")
            && !path.starts_with("/nix")
            && safe_components
            && !root
                .bytes()
                .any(|byte| matches!(byte, b'?' | b'&' | b'#' | b'%')),
        "AOS_NIX_EVAL_STORE must name an isolated absolute local root"
    );

    Ok(())
}

/// Returns environment bindings for privileged AOS store management.
///
/// Root control operations use the local store and image baseline configuration
/// even when a login shell selects the optional multi-user daemon. Non-root
/// callers retain their normal client configuration. This helper is intended
/// for package imports and configuration activation, not ordinary build CLIs.
pub fn aos_management_nix_env() -> Vec<(&'static str, String)> {
    management_bindings(aos_nix_env(), rustix::process::geteuid().is_root())
}

fn management_bindings(
    mut bindings: Vec<(&'static str, String)>,
    privileged: bool,
) -> Vec<(&'static str, String)> {
    if privileged {
        bindings.extend([
            ("NIX_REMOTE", "local".to_owned()),
            ("NIX_CONF_DIR", "/etc/nix".to_owned()),
            ("NIX_USER_CONF_FILES", String::new()),
            ("NIX_CONFIG", String::new()),
        ]);
    }

    bindings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluator_store_admits_only_isolated_absolute_local_roots() {
        use std::ffi::OsStr;

        assert!(validate_evaluator_store(OsStr::new("local?root=/var/lib/aos/evaluator")).is_ok());
        for uri in [
            "",
            "daemon",
            "local",
            "local?root=relative",
            "local?root=/",
            "local?root=/nix/state",
            "local?root=/tmp/../nix",
            "local?root=/tmp/store?extra=1",
        ] {
            assert!(validate_evaluator_store(OsStr::new(uri)).is_err(), "{uri}");
        }
    }

    #[test]
    fn privileged_management_selects_local_baseline_without_changing_clients() {
        let layout = vec![("NIX_STORE_DIR", "/fixture/store".to_owned())];
        assert_eq!(management_bindings(layout.clone(), false), layout);

        let management = management_bindings(layout.clone(), true);
        assert!(management.contains(&layout[0]));
        assert!(management.contains(&("NIX_REMOTE", "local".to_owned())));
        assert!(management.contains(&("NIX_CONF_DIR", "/etc/nix".to_owned())));
        assert!(management.contains(&("NIX_CONFIG", String::new())));
        assert!(management.contains(&("NIX_USER_CONF_FILES", String::new())));
    }

    // `AOS_ROOT` is process-global state, and cargo runs tests in
    // parallel within one binary. Splitting the scenarios across
    // separate `#[test]` functions made them race: one test's
    // `set_var("AOS_ROOT", …)` could land between another's
    // `remove_var` and its assertion, so the "unset" case observed a
    // value set by a sibling and failed intermittently. The only
    // race-free way to exercise multiple `AOS_ROOT` values is to drive
    // them sequentially from a single test with one save/restore, so
    // they are consolidated here. The other in-crate reader of
    // `AOS_ROOT` (`nix::runner::find_project_root`, runtime-only) has
    // no test that depends on a particular value, so it tolerates
    // whichever value is transiently set while this test runs.

    #[test]
    fn aos_nix_env_from_root() {
        // Snapshot whatever the ambient environment had; restore at the
        // end so this test leaves `AOS_ROOT` exactly as it found it.
        let saved_root = std::env::var("AOS_ROOT").ok();
        let saved_store_dir = std::env::var("AOS_NIX_STORE_DIR").ok();
        let saved_state_dir = std::env::var("AOS_NIX_STATE_DIR").ok();
        let saved_log_dir = std::env::var("AOS_NIX_LOG_DIR").ok();

        // Unset → empty, so callers can chain `.envs(aos_nix_env())`
        // unconditionally.
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::remove_var("AOS_ROOT") };
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::remove_var("AOS_NIX_STORE_DIR") };
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::remove_var("AOS_NIX_STATE_DIR") };
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::remove_var("AOS_NIX_LOG_DIR") };
        assert!(aos_nix_env().is_empty());

        // Set → both store and state dirs derived from the root.
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::set_var("AOS_ROOT", "/var/lib/aos-test") };
        let env = aos_nix_env();
        assert_eq!(env.len(), 3);
        assert_eq!(env[0].0, "NIX_STORE_DIR");
        assert_eq!(env[0].1, "/var/lib/aos-test/store");
        assert_eq!(env[1].0, "NIX_STATE_DIR");
        assert_eq!(env[1].1, "/var/lib/aos-test/var/nix");
        assert_eq!(env[2].0, "NIX_LOG_DIR");
        assert_eq!(env[2].1, "/var/lib/aos-test/var/nix/log/nix");

        // A trailing slash on the root is normalised away.
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::set_var("AOS_ROOT", "/var/lib/aos-test/") };
        let env = aos_nix_env();
        assert_eq!(env[0].1, "/var/lib/aos-test/store");
        assert_eq!(env[1].1, "/var/lib/aos-test/var/nix");
        assert_eq!(env[2].1, "/var/lib/aos-test/var/nix/log/nix");

        // Explicit store/state/log overrides are respected while AOS_ROOT still
        // provides the default root context for callers that need it.
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::set_var("AOS_NIX_STORE_DIR", "/shared/aos/store") };
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::set_var("AOS_NIX_STATE_DIR", "/client/aos/var/nix") };
        // SAFETY: see module-level note on parallelism.
        unsafe { std::env::set_var("AOS_NIX_LOG_DIR", "/client/aos/log/nix") };
        let env = aos_nix_env();
        assert_eq!(env[0].1, "/shared/aos/store");
        assert_eq!(env[1].1, "/client/aos/var/nix");
        assert_eq!(env[2].1, "/client/aos/log/nix");

        // Restore the ambient value.
        match saved_root {
            // SAFETY: see module-level note on parallelism.
            Some(v) => unsafe { std::env::set_var("AOS_ROOT", v) },
            None => unsafe { std::env::remove_var("AOS_ROOT") },
        }
        match saved_store_dir {
            // SAFETY: see module-level note on parallelism.
            Some(v) => unsafe { std::env::set_var("AOS_NIX_STORE_DIR", v) },
            None => unsafe { std::env::remove_var("AOS_NIX_STORE_DIR") },
        }
        match saved_state_dir {
            // SAFETY: see module-level note on parallelism.
            Some(v) => unsafe { std::env::set_var("AOS_NIX_STATE_DIR", v) },
            None => unsafe { std::env::remove_var("AOS_NIX_STATE_DIR") },
        }
        match saved_log_dir {
            // SAFETY: see module-level note on parallelism.
            Some(v) => unsafe { std::env::set_var("AOS_NIX_LOG_DIR", v) },
            None => unsafe { std::env::remove_var("AOS_NIX_LOG_DIR") },
        }
    }
}
