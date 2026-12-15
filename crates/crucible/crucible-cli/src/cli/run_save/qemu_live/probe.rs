//! Packaged QEMU probing and delegated debug admission.

use super::*;

#[cfg(all(target_os = "linux", not(any(test, feature = "test-double"))))]
use crucible_daemon::{
    ProductionPluginProbeRequest, QemuAttemptHostConfig, run_guarded_production_plugin_probe,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveQemuProbeEvidence {
    pub(crate) qemu_build_id: String,
    pub(crate) plugin_abi: String,
    pub(crate) completed_icount: u64,
    pub(crate) execution_fingerprint: String,
}

pub(crate) trait LiveQemuProbeRunner {
    fn run_probe(
        &mut self,
        backend: &ResolvedLocalBackend,
    ) -> Result<LiveQemuProbeEvidence, CliError>;
}

#[cfg(any(test, feature = "test-double"))]
pub(super) struct TestDoubleSelftestProbeRunner;

#[cfg(any(test, feature = "test-double"))]
impl LiveQemuProbeRunner for TestDoubleSelftestProbeRunner {
    fn run_probe(
        &mut self,
        _backend: &ResolvedLocalBackend,
    ) -> Result<LiveQemuProbeEvidence, CliError> {
        Err(backend_error(
            "test-double QEMU selftest requires an explicitly injected probe runner",
        ))
    }
}

#[cfg(not(any(test, feature = "test-double")))]
pub(super) struct ProductionLiveQemuProbeRunner {
    #[cfg(target_os = "linux")]
    deployment_path: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    artifact_dir: PathBuf,
    #[cfg(target_os = "linux")]
    host: Option<QemuAttemptHostConfig>,
}

#[cfg(all(target_os = "linux", not(any(test, feature = "test-double"))))]
impl ProductionLiveQemuProbeRunner {
    pub(super) fn new(deployment_path: Option<PathBuf>, artifact_dir: PathBuf) -> Self {
        Self {
            deployment_path,
            artifact_dir,
            host: None,
        }
    }
}

#[cfg(not(any(test, feature = "test-double")))]
impl LiveQemuProbeRunner for ProductionLiveQemuProbeRunner {
    fn run_probe(
        &mut self,
        backend: &ResolvedLocalBackend,
    ) -> Result<LiveQemuProbeEvidence, CliError> {
        let (qemu_build_id, plugin_abi) = match backend {
            ResolvedLocalBackend::Qemu {
                qemu_build_id,
                plugin_abi,
                ..
            } => (qemu_build_id, plugin_abi),
            #[cfg(any(test, feature = "test-double"))]
            ResolvedLocalBackend::Double => {
                return Err(backend_error("live QEMU probe requires the QEMU backend"));
            }
        };
        #[cfg(target_os = "linux")]
        let report = {
            if self.host.is_none() {
                let deployment = resolve_cli_attempt_deployment(
                    self.deployment_path.as_deref(),
                    &self.artifact_dir,
                )
                .map_err(|error| {
                    backend_error(format!("load selftest host deployment: {error}"))
                })?;
                self.host = Some(deployment.host);
            }
            let host = self.host.clone().ok_or_else(|| {
                backend_error("live QEMU selftest has no resolved host deployment")
            })?;
            run_live_qemu_backend_probe(backend, host)?
        };
        #[cfg(not(target_os = "linux"))]
        let report = run_live_qemu_backend_probe(backend)?;
        let execution_fingerprint = report.execution_fingerprint.ok_or_else(|| {
            backend_error("live QEMU probe did not publish an execution fingerprint")
        })?;
        Ok(LiveQemuProbeEvidence {
            qemu_build_id: qemu_build_id.clone(),
            plugin_abi: plugin_abi.clone(),
            completed_icount: report.completed_icount,
            execution_fingerprint: format_content_hash_ref(execution_fingerprint),
        })
    }
}

#[path = "local_debug.rs"]
mod local_debug;

/// Executes local QEMU debugging via an ephemeral in-process `LifecycleControlPlane`
/// and `crucible-qemu-debug-gateway` listener on `127.0.0.1:0`.
pub(crate) fn run_local_qemu_debug_workflow(
    backend: &ResolvedLocalBackend,
    plan: &DebugInvocationPlan,
) -> Result<Vec<String>, CliError> {
    if matches!(plan.target, DebugPlanTarget::Session(_)) {
        return reject_remote_only_local_debug(plan);
    }
    let target = local_debug::load_local_debug_target(plan)?;
    local_debug::run_ephemeral_local_qemu_debug(backend, plan, target)
}

fn reject_remote_only_local_debug(plan: &DebugInvocationPlan) -> Result<Vec<String>, CliError> {
    let target = match &plan.target {
        DebugPlanTarget::Artifact(path) => {
            format!(
                "artifact:{}",
                escape_debug_plan_field(&path.display().to_string())
            )
        }
        DebugPlanTarget::Savepoint(hash) => {
            format!("savepoint:{}", format_content_hash_ref(*hash))
        }
        DebugPlanTarget::Session(address) => {
            format!("session:{}", escape_debug_plan_field(address))
        }
    };
    let coordinate = match &plan.coordinate {
        DebugPlanCoordinate::Current => String::from("current"),
        DebugPlanCoordinate::At(coordinate) => debug_coordinate_label(coordinate),
        DebugPlanCoordinate::AtEvent(sequence) => format!("event:{sequence}"),
        DebugPlanCoordinate::AtFailure => String::from("failure"),
        DebugPlanCoordinate::AtCheckpoint(hash) => {
            format!("checkpoint:{}", format_content_hash_ref(*hash))
        }
    };
    let requested_operation = match &plan.verb {
        DebugInteractiveVerbPlan::AttachGdb => String::from("attach-gdb"),
        DebugInteractiveVerbPlan::ForkDebug => String::from("fork-debug"),
        DebugInteractiveVerbPlan::Goto(coordinate) => {
            format!("goto:{}", debug_coordinate_label(coordinate))
        }
        DebugInteractiveVerbPlan::ReverseStep { grain } => {
            format!("reverse-step:{}", reverse_step_grain_label(*grain))
        }
        DebugInteractiveVerbPlan::ReverseContinue { condition } => {
            format!("reverse-continue:{}", escape_debug_plan_field(condition))
        }
        DebugInteractiveVerbPlan::Exec { .. } => String::from("exec"),
        DebugInteractiveVerbPlan::Pty { .. } => String::from("pty"),
        DebugInteractiveVerbPlan::Ssh => String::from("ssh"),
    };
    Err(backend_error(format!(
        "local debugger execution is unavailable for requested_operation={requested_operation} target={target} coordinate={coordinate}; no debug operation was executed; use an authenticated live daemon session, or use replay/verify for artifact evidence"
    )))
}

fn reverse_step_grain_label(grain: crucible_engine::DebugReverseStepGrain) -> &'static str {
    match grain {
        crucible_engine::DebugReverseStepGrain::Instruction => "instruction",
        crucible_engine::DebugReverseStepGrain::Decision => "decision",
        crucible_engine::DebugReverseStepGrain::Quantum => "quantum",
        crucible_engine::DebugReverseStepGrain::Event => "event",
        crucible_engine::DebugReverseStepGrain::Assertion => "assertion",
        crucible_engine::DebugReverseStepGrain::Timer => "timer",
    }
}

fn debug_coordinate_label(coordinate: &crucible_engine::DebugCoordinate) -> String {
    match coordinate {
        crucible_engine::DebugCoordinate::Configuration(configuration) => {
            format!(
                "configuration:{}",
                format_content_hash_ref(configuration.id())
            )
        }
        crucible_engine::DebugCoordinate::Checkpoint(checkpoint) => {
            format!("checkpoint:{}", format_content_hash_ref(*checkpoint))
        }
        crucible_engine::DebugCoordinate::EventSequence(sequence) => format!("event:{sequence}"),
        crucible_engine::DebugCoordinate::VirtualTime(at) => format!("vtime:{}", at.ticks),
        crucible_engine::DebugCoordinate::NodeIcount { node, icount } => format!(
            "icount:{}:{}",
            escape_debug_plan_field(&node.name),
            icount.retired
        ),
    }
}

fn escape_debug_plan_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// Boots one bounded live QEMU/plugin probe and returns its observed proof.
#[cfg(all(target_os = "linux", not(any(test, feature = "test-double"))))]
pub(crate) fn run_live_qemu_backend_probe(
    backend: &ResolvedLocalBackend,
    host: QemuAttemptHostConfig,
) -> Result<crucible_daemon::ProductionPluginProbeReport, CliError> {
    let (qemu, plugin) = match backend {
        ResolvedLocalBackend::Qemu { qemu, plugin, .. } => (qemu, plugin),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error("live QEMU probe requires the QEMU backend"));
        }
    };
    let kernel = required_live_qemu_asset(
        None,
        "CRUCIBLE_KERNEL",
        option_env!("CRUCIBLE_AOS_KERNEL"),
        "kernel",
    )?;
    let root_image = required_live_qemu_asset(
        None,
        "CRUCIBLE_ROOT_IMAGE",
        option_env!("CRUCIBLE_AOS_ROOT_IMAGE"),
        "root image",
    )?;
    let architecture = live_qemu_native_guest_architecture()?;
    let mut request =
        ProductionPluginProbeRequest::new(qemu, plugin, kernel, root_image, architecture, host);
    if let Some(cmdline) = live_qemu_kernel_cmdline(None, architecture) {
        request = request.with_kernel_cmdline(cmdline);
    }
    run_guarded_production_plugin_probe(request).map_err(|error| {
        backend_error(format!(
            "live local QEMU/plugin execution failed after hermetic discovery: {error}"
        ))
    })
}

#[cfg(all(not(target_os = "linux"), not(any(test, feature = "test-double"))))]
pub(crate) fn run_live_qemu_backend_probe(
    _backend: &ResolvedLocalBackend,
) -> Result<crucible_daemon::ProductionPluginProbeReport, CliError> {
    Err(backend_error(
        "live local QEMU/plugin execution requires a Linux host",
    ))
}

pub(super) fn required_live_qemu_asset(
    cli_override: Option<&Path>,
    environment_name: &'static str,
    package_hint: Option<&'static str>,
    label: &'static str,
) -> Result<PathBuf, CliError> {
    let path = cli_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os(environment_name).map(PathBuf::from))
        .or_else(|| package_hint.map(PathBuf::from))
        .ok_or_else(|| {
            backend_error(format!(
                "live local QEMU execution requires the AOS {label}; pass the CLI flag, set {environment_name}, or use the packaged CLI closure"
            ))
        })?;
    validate_readable_file_artifact(label, &path)?;
    Ok(path)
}

pub(super) fn optional_live_qemu_asset(
    cli_override: Option<&Path>,
    environment_name: &'static str,
    package_hint: Option<&'static str>,
    label: &'static str,
) -> Result<Option<PathBuf>, CliError> {
    let Some(path) = cli_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os(environment_name).map(PathBuf::from))
        .or_else(|| package_hint.map(PathBuf::from))
    else {
        return Ok(None);
    };
    validate_readable_file_artifact(label, &path)?;
    Ok(Some(path))
}

const DEFAULT_X86_64_KERNEL_CMDLINE: &str =
    "console=ttyS0 reboot=k panic=1 root=/dev/vda ro net.ifnames=0 init=/init";
const DEFAULT_AARCH64_KERNEL_CMDLINE: &str =
    "console=ttyAMA0 reboot=k panic=1 root=/dev/vda ro net.ifnames=0 init=/init";

pub(super) fn default_live_qemu_kernel_cmdline(
    architecture: crucible_engine::VmArchitecture,
) -> &'static str {
    match architecture {
        crucible_engine::VmArchitecture::X86_64 => DEFAULT_X86_64_KERNEL_CMDLINE,
        crucible_engine::VmArchitecture::Aarch64 => DEFAULT_AARCH64_KERNEL_CMDLINE,
    }
}

pub(super) fn live_qemu_kernel_cmdline(
    cli_override: Option<&str>,
    architecture: crucible_engine::VmArchitecture,
) -> Option<String> {
    let explicit = cli_override
        .map(str::to_owned)
        .or_else(|| std::env::var("CRUCIBLE_KERNEL_CMDLINE").ok())
        .or_else(|| option_env!("CRUCIBLE_AOS_KERNEL_CMDLINE").map(str::to_owned));
    match explicit {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value),
        None => Some(default_live_qemu_kernel_cmdline(architecture).to_owned()),
    }
}

pub(super) fn live_qemu_root_image_format(
    cli_override: Option<RootImageFormatArg>,
) -> Result<crucible_daemon::QemuRootImageFormat, CliError> {
    if let Some(format) = cli_override {
        return Ok(format.qemu_format());
    }
    match std::env::var("CRUCIBLE_ROOT_IMAGE_FORMAT").as_deref() {
        Ok("raw") | Err(std::env::VarError::NotPresent) => {
            Ok(crucible_daemon::QemuRootImageFormat::Raw)
        }
        Ok("qcow2") => Ok(crucible_daemon::QemuRootImageFormat::Qcow2),
        Ok(value) => Err(backend_error(format!(
            "CRUCIBLE_ROOT_IMAGE_FORMAT has unsupported value `{value}` (expected `raw` or `qcow2`)"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(backend_error(
            "CRUCIBLE_ROOT_IMAGE_FORMAT is not valid UTF-8",
        )),
    }
}

/// Resolves the architecture of the package-native guest artifact triplet.
pub(super) fn live_qemu_native_guest_architecture()
-> Result<crucible_engine::VmArchitecture, CliError> {
    match std::env::var("CRUCIBLE_NATIVE_GUEST_ARCHITECTURE").as_deref() {
        Ok("aarch64") => Ok(crucible_engine::VmArchitecture::Aarch64),
        Ok("x86_64") | Err(std::env::VarError::NotPresent) => {
            Ok(crucible_engine::VmArchitecture::X86_64)
        }
        Ok(value) => Err(backend_error(format!(
            "CRUCIBLE_NATIVE_GUEST_ARCHITECTURE has unsupported value `{value}`"
        ))),
        Err(std::env::VarError::NotUnicode(_)) => Err(backend_error(
            "CRUCIBLE_NATIVE_GUEST_ARCHITECTURE is not valid UTF-8",
        )),
    }
}

/// Resolves the packaged AArch64 guest artifact triplet when it is available.
///
/// # Errors
///
/// Returns an error when an override asset is unreadable or the architecture-specific
/// kernel, root image, and kernel command line are not configured together.
pub(super) fn live_qemu_aarch64_assets()
-> Result<Option<(PathBuf, PathBuf, Option<String>)>, CliError> {
    let kernel = optional_live_qemu_asset(
        None,
        "CRUCIBLE_KERNEL_AARCH64",
        option_env!("CRUCIBLE_AOS_KERNEL_AARCH64"),
        "AArch64 kernel",
    )?;
    let root_image = optional_live_qemu_asset(
        None,
        "CRUCIBLE_ROOT_IMAGE_AARCH64",
        option_env!("CRUCIBLE_AOS_ROOT_IMAGE_AARCH64"),
        "AArch64 root image",
    )?;
    let kernel_cmdline = std::env::var("CRUCIBLE_KERNEL_CMDLINE_AARCH64")
        .ok()
        .or_else(|| option_env!("CRUCIBLE_AOS_KERNEL_CMDLINE_AARCH64").map(str::to_owned));

    resolve_aarch64_guest_assets(kernel, root_image, kernel_cmdline)
}

fn resolve_aarch64_guest_assets(
    kernel: Option<PathBuf>,
    root_image: Option<PathBuf>,
    kernel_cmdline: Option<String>,
) -> Result<Option<(PathBuf, PathBuf, Option<String>)>, CliError> {
    match (kernel, root_image, kernel_cmdline) {
        (Some(kernel), Some(root_image), Some(kernel_cmdline)) => {
            let cmdline = (!kernel_cmdline.trim().is_empty()).then_some(kernel_cmdline);
            Ok(Some((kernel, root_image, cmdline)))
        }
        (Some(kernel), Some(root_image), None) => Ok(Some((
            kernel,
            root_image,
            Some(DEFAULT_AARCH64_KERNEL_CMDLINE.to_owned()),
        ))),
        (None, None, None) => Ok(None),
        _ => Err(backend_error(
            "AArch64 guest support requires CRUCIBLE_KERNEL_AARCH64 and CRUCIBLE_ROOT_IMAGE_AARCH64 together",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_kernel_cmdline_is_built_into_the_cli_per_architecture() {
        assert_eq!(
            default_live_qemu_kernel_cmdline(crucible_engine::VmArchitecture::X86_64),
            "console=ttyS0 reboot=k panic=1 root=/dev/vda ro net.ifnames=0 init=/init"
        );
        assert_eq!(
            default_live_qemu_kernel_cmdline(crucible_engine::VmArchitecture::Aarch64),
            "console=ttyAMA0 reboot=k panic=1 root=/dev/vda ro net.ifnames=0 init=/init"
        );
        assert_eq!(
            live_qemu_kernel_cmdline(Some(""), crucible_engine::VmArchitecture::X86_64),
            None
        );
        assert_eq!(
            live_qemu_kernel_cmdline(
                Some("console=ttyS0 custom=1"),
                crucible_engine::VmArchitecture::X86_64
            ),
            Some(String::from("console=ttyS0 custom=1"))
        );
    }

    #[test]
    fn absent_aarch64_assets_disable_cross_architecture_support() {
        let assets = resolve_aarch64_guest_assets(None, None, None);

        assert!(matches!(assets, Ok(None)));
    }

    #[test]
    fn complete_aarch64_assets_preserve_the_architecture_specific_cmdline() {
        let kernel = PathBuf::from("aarch64-kernel");
        let root_image = PathBuf::from("aarch64-root-image");
        let kernel_cmdline = String::from("console=ttyAMA0 root=/dev/vda");

        let assets = match resolve_aarch64_guest_assets(
            Some(kernel.clone()),
            Some(root_image.clone()),
            Some(kernel_cmdline.clone()),
        ) {
            Ok(assets) => assets,
            Err(error) => panic!("complete AArch64 assets did not resolve: {error}"),
        };

        assert_eq!(assets, Some((kernel, root_image, Some(kernel_cmdline))));
    }

    #[test]
    fn aarch64_assets_without_explicit_cmdline_use_builtin_default() {
        let kernel = PathBuf::from("aarch64-kernel");
        let root_image = PathBuf::from("aarch64-root-image");

        let assets = match resolve_aarch64_guest_assets(
            Some(kernel.clone()),
            Some(root_image.clone()),
            None,
        ) {
            Ok(assets) => assets,
            Err(error) => panic!("AArch64 assets with default cmdline did not resolve: {error}"),
        };

        assert_eq!(
            assets,
            Some((
                kernel,
                root_image,
                Some(String::from(DEFAULT_AARCH64_KERNEL_CMDLINE)),
            ))
        );
    }

    #[test]
    fn incomplete_aarch64_assets_fail_closed() {
        let configurations = [
            (Some(PathBuf::from("kernel")), None, None),
            (None, Some(PathBuf::from("root-image")), None),
            (None, None, Some(String::from("console=ttyAMA0"))),
        ];

        for (kernel, root_image, kernel_cmdline) in configurations {
            let error = match resolve_aarch64_guest_assets(kernel, root_image, kernel_cmdline) {
                Ok(assets) => panic!("incomplete AArch64 assets resolved as {assets:?}"),
                Err(error) => error,
            };

            assert!(error.to_string().contains(
                "CRUCIBLE_KERNEL_AARCH64 and CRUCIBLE_ROOT_IMAGE_AARCH64 together"
            ));
        }
    }
}
