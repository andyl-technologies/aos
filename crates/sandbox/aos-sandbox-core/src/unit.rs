//! Systemd transient unit properties and `systemd-nspawn` argument rendering.
//!
//! Mirrors `Sandbox.Unit`. Every hardening option is fixed and independent of
//! the spec; every argument before the PID 1 store path starts with `--`.

use crate::alloc::host_uid;
use crate::confine::{DENIED_SYSCALLS, DROPPED_CAPS, FAMILIES};
use crate::layout::{Runtime, SLICE, child_slice, netns};
use crate::spec::{InitMode, Spec};

/// Host-supplied parameters for rendering a sandbox's transient unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitHost {
    /// Numeric sandbox identifier.
    pub id: u64,
    /// Allocated slot index.
    pub slot: u64,
    /// First host UID of slot 0 (`HostPolicy.uid_base`).
    pub uid_base: u64,
    /// Store path of `aos-sbx-init`.
    pub init: String,
}

/// Renders the systemd transient unit properties for `host` and `spec`.
#[must_use]
pub fn properties(host: &UnitHost, spec: &Spec) -> Vec<(String, String)> {
    let slice_name = spec
        .nesting
        .parent
        .map_or_else(|| SLICE.to_string(), child_slice);
    let mut props = vec![
        (
            "Description".to_string(),
            format!("AOS sandbox {}", host.id),
        ),
        ("Slice".to_string(), slice_name),
        ("Type".to_string(), "notify".to_string()),
        ("NotifyAccess".to_string(), "main".to_string()),
        ("Delegate".to_string(), "yes".to_string()),
        ("KillMode".to_string(), "mixed".to_string()),
        ("OOMPolicy".to_string(), "kill".to_string()),
        ("LimitCORE".to_string(), "0".to_string()),
        ("MemoryMax".to_string(), spec.limits.memory.to_string()),
        ("MemorySwapMax".to_string(), "0".to_string()),
        ("CPUQuota".to_string(), format!("{}%", spec.limits.cpu)),
        ("TasksMax".to_string(), spec.limits.tasks.to_string()),
        ("DevicePolicy".to_string(), "closed".to_string()),
        ("DeviceAllow".to_string(), "char-pts rw".to_string()),
        ("NetworkNamespacePath".to_string(), netns(host.id)),
        ("StandardOutput".to_string(), "journal".to_string()),
        ("StandardError".to_string(), "journal".to_string()),
        ("LogNamespace".to_string(), "aos-sandbox".to_string()),
        (
            "LogExtraFields".to_string(),
            format!("AOS_SANDBOX={}", host.id),
        ),
    ];

    if spec.fuse {
        props.push(("DeviceAllow".to_string(), "/dev/fuse rwm".to_string()));
    }

    props
}

/// Renders the exact argument vector passed after `systemd-nspawn`.
#[must_use]
pub fn argv(host: &UnitHost, spec: &Spec) -> Vec<String> {
    let uid_first = host_uid(host.uid_base, host.slot, 0);

    let mut args = vec![
        "--settings=no".to_string(),
        "--register=no".to_string(),
        "--keep-unit".to_string(),
        format!("--private-users={uid_first}:65536"),
        "--private-users-ownership=off".to_string(),
        "--no-new-privileges=yes".to_string(),
        format!("--drop-capability={}", DROPPED_CAPS.join(",")),
        format!("--system-call-filter=~{}", DENIED_SYSCALLS.join(" ")),
        format!("--restrict-address-families={}", FAMILIES.join(" ")),
        "--quiet".to_string(),
        "--notify-ready=yes".to_string(),
        "--kill-signal=SIGRTMIN+3".to_string(),
        "--console=pipe".to_string(),
        format!("--directory={}", Runtime::Root.path(host.id)),
        format!("--machine=aos-sandbox-{}", host.id),
        "--resolv-conf=off".to_string(),
        "--timezone=off".to_string(),
        "--link-journal=no".to_string(),
        format!(
            "--bind-ro={}:/etc/resolv.conf",
            Runtime::ResolvConf.path(host.id)
        ),
        if spec.nesting.build_broker || spec.init_mode == InitMode::Ephemeral {
            format!("--bind-ro={}:/nix/store", Runtime::Store.path(host.id))
        } else {
            format!("--bind={}:/nix/store", Runtime::Store.path(host.id))
        },
        format!("--bind-ro={}", host.init),
        format!("--bind-ro={}:/mnt", Runtime::Mnt.path(host.id)),
        format!(
            "--bind-ro={}:/run/host/config",
            Runtime::Config.path(host.id)
        ),
        format!(
            "--bind-ro={}:/run/host/profile",
            Runtime::HostProfile.path(host.id)
        ),
    ];

    if !spec.sockets.is_empty() {
        args.push(format!(
            "--bind-ro={}:/run/host/sockets",
            Runtime::Sockets.path(host.id)
        ));
    }

    if spec.nesting.max_depth > 0 {
        args.push(format!(
            "--bind={}:/run/host/sandbox.sock",
            Runtime::ChildSocket.path(host.id)
        ));
    }

    if spec.nesting.build_broker {
        args.push(format!(
            "--bind={}:/run/host/build.sock",
            Runtime::BuildSocket.path(host.id)
        ));
        args.push(format!(
            "--bind={}:/run/host/reapi.sock",
            Runtime::ReapiSocket.path(host.id)
        ));
    }

    for secret in &spec.secrets {
        args.push(format!(
            "--load-credential={}:{}",
            secret.name,
            Runtime::Secret(&secret.name).path(host.id)
        ));
    }

    args.push("--".to_string());
    args.push(host.init.clone());
    if spec.init_mode == InitMode::Ephemeral {
        args.push("--ephemeral".to_string());
    }
    args
}
