//! Systemd transient unit properties and `systemd-nspawn` argument rendering.
//!
//! Mirrors `Sandbox.Unit`. Every hardening option is fixed and independent of
//! the spec; every argument before the PID 1 store path starts with `--`.

use crate::alloc::host_uid;
use crate::confine::{denied_syscalls_for, dropped_caps_for, families_for};
use crate::layout::{Runtime, SLICE, netns, sandbox_slice_for_chain};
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

/// Renders the systemd transient unit properties for `host` and `spec`,
/// deriving the slice name from `spec.nesting`.
///
/// For multi-level nested hierarchies where the daemon knows the full ancestor
/// chain, call [`properties_with_slice`] with the slice produced by
/// [`crate::layout::sandbox_slice_for_chain`].
#[must_use]
pub fn properties(host: &UnitHost, spec: &Spec) -> Vec<(String, String)> {
    properties_with_slice(host, spec, None)
}

/// Renders the systemd transient unit properties for `host` and `spec`,
/// optionally overriding the systemd `Slice=` property with `slice_override`.
///
/// When `slice_override` is `None`:
/// - a non-nesting root sandbox (`parent = None, max_depth = 0`) uses [`SLICE`];
/// - a nesting root parent (`parent = None, max_depth > 0`) uses
///   `aos-sandbox-p<id>.slice`;
/// - a leaf child (`parent = Some(p), max_depth = 0`) uses `aos-sandbox-p<p>.slice`;
/// - a nesting child (`parent = Some(p), max_depth > 0`) uses
///   `aos-sandbox-p<p>-p<id>.slice`.
#[must_use]
pub fn properties_with_slice(
    host: &UnitHost,
    spec: &Spec,
    slice_override: Option<&str>,
) -> Vec<(String, String)> {
    let slice_name = match slice_override {
        Some(explicit) => explicit.to_string(),
        None => {
            let self_id =
                (spec.nesting.max_depth > 0 || spec.nesting.build_broker).then_some(host.id);
            match spec.nesting.parent {
                Some(parent_id) => sandbox_slice_for_chain(&[parent_id], self_id),
                None if self_id.is_some() => sandbox_slice_for_chain(&[], self_id),
                None => SLICE.to_string(),
            }
        }
    };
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
    if spec.kvm {
        props.push(("DeviceAllow".to_string(), "/dev/kvm rw".to_string()));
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
        format!(
            "--drop-capability={}",
            dropped_caps_for(spec.init_mode).join(",")
        ),
        format!(
            "--system-call-filter=~{}",
            denied_syscalls_for(spec.init_mode).join(" ")
        ),
        format!(
            "--restrict-address-families={}",
            families_for(spec.init_mode).join(" ")
        ),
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

    if spec.kvm {
        args.push("--bind=/dev/kvm".to_string());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nesting::NestingSpec;
    use crate::spec::{Limits, Network};

    fn sample_host(id: u64) -> UnitHost {
        UnitHost {
            id,
            slot: 0,
            uid_base: 1_073_741_824,
            init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
        }
    }

    fn sample_spec(nesting: NestingSpec) -> Spec {
        Spec {
            version: 1,
            name: "s".to_string(),
            base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
            roots: Vec::new(),
            limits: Limits {
                memory: 268_435_456,
                cpu: 200,
                tasks: 256,
                disk: 1_073_741_824,
            },
            fuse: false,
            kvm: false,
            network: Network::default(),
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            caches: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            init_mode: InitMode::Systemd,
            nesting,
        }
    }

    fn slice_prop(props: &[(String, String)]) -> &str {
        props
            .iter()
            .find(|(k, _)| k == "Slice")
            .map(|(_, v)| v.as_str())
            .unwrap()
    }

    #[test]
    fn unit_properties_assign_nested_slice_hierarchy() {
        let leaf_root = sample_spec(NestingSpec::default());
        assert_eq!(
            slice_prop(&properties(&sample_host(10), &leaf_root)),
            "aos-sandbox.slice"
        );

        let nesting_root = sample_spec(NestingSpec {
            max_depth: 2,
            max_children: 4,
            parent: None,
            disk_pool: 4096,
            build_broker: false,
        });
        assert_eq!(
            slice_prop(&properties(&sample_host(10), &nesting_root)),
            "aos-sandbox-p10.slice"
        );

        let leaf_child = sample_spec(NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: Some(10),
            disk_pool: 0,
            build_broker: false,
        });
        assert_eq!(
            slice_prop(&properties(&sample_host(11), &leaf_child)),
            "aos-sandbox-p10.slice"
        );

        let nesting_child = sample_spec(NestingSpec {
            max_depth: 1,
            max_children: 2,
            parent: Some(10),
            disk_pool: 2048,
            build_broker: false,
        });
        assert_eq!(
            slice_prop(&properties(&sample_host(12), &nesting_child)),
            "aos-sandbox-p10-p12.slice"
        );

        // Explicit full ancestor-chain slice override for grandchildren.
        let grandchild_slice = sandbox_slice_for_chain(&[10, 12], None);
        assert_eq!(
            slice_prop(&properties_with_slice(
                &sample_host(13),
                &leaf_child,
                Some(&grandchild_slice)
            )),
            "aos-sandbox-p10-p12.slice"
        );
    }

    #[test]
    fn ephemeral_unit_argv_applies_tightened_caps_seccomp_and_address_families() {
        let mut spec = sample_spec(NestingSpec::default());
        spec.init_mode = InitMode::Ephemeral;
        let args = argv(&sample_host(7), &spec);

        let cap_arg = args
            .iter()
            .find(|a| a.starts_with("--drop-capability="))
            .expect("drop-capability flag");
        for cap in [
            "CAP_SYS_ADMIN",
            "CAP_SYS_PTRACE",
            "CAP_SYS_RESOURCE",
            "CAP_SETFCAP",
            "CAP_SYS_CHROOT",
        ] {
            assert!(cap_arg.contains(cap), "missing {cap} in {cap_arg}");
        }

        let sc_arg = args
            .iter()
            .find(|a| a.starts_with("--system-call-filter=~"))
            .expect("system-call-filter flag");
        for sc in [
            "unshare",
            "setns",
            "clone3",
            "bpf",
            "perf_event_open",
            "ptrace",
            "mount",
            "fsopen",
            "fsmount",
            "move_mount",
            "open_tree",
        ] {
            assert!(sc_arg.contains(sc), "missing {sc} in {sc_arg}");
        }

        let fam_arg = args
            .iter()
            .find(|a| a.starts_with("--restrict-address-families="))
            .expect("restrict-address-families flag");
        assert_eq!(
            fam_arg,
            "--restrict-address-families=AF_UNIX AF_INET AF_INET6"
        );
        assert_eq!(args.last().map(String::as_str), Some("--ephemeral"));
    }

    #[test]
    fn build_broker_gets_parent_slice_and_kvm_emits_device_allow_and_bind() {
        let mut spec = sample_spec(NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: None,
            disk_pool: 0,
            build_broker: true,
        });
        let props = properties(&sample_host(19), &spec);
        assert_eq!(slice_prop(&props), "aos-sandbox-p19.slice");
        assert!(props.contains(&("DevicePolicy".to_string(), "closed".to_string())));
        assert!(!props.contains(&("DeviceAllow".to_string(), "/dev/kvm rw".to_string())));
        assert!(!argv(&sample_host(19), &spec).contains(&"--bind=/dev/kvm".to_string()));

        spec.kvm = true;
        let kvm_props = properties(&sample_host(19), &spec);
        assert!(kvm_props.contains(&("DevicePolicy".to_string(), "closed".to_string())));
        assert!(kvm_props.contains(&("DeviceAllow".to_string(), "/dev/kvm rw".to_string())));
        assert!(argv(&sample_host(19), &spec).contains(&"--bind=/dev/kvm".to_string()));
    }
}
