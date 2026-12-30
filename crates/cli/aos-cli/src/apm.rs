//! Shared installed entry point for the public `apm` command and the private
//! package runtime, provisioning evaluator, boot configuration, and rollout
//! helpers.

/// Selects the package command surface from the installed entry-point name.
#[tokio::main]
async fn main() {
    match aos_cli_ui::invocation::binary_name().as_str() {
        "aos-package-runtime" => aos_cli::entry::package_runtime_main().await,
        "aos-boot-configuration" => aos_cli::entry::boot_configuration_main(),
        "aos-provisioning-configuration-evaluator" => {
            aos_cli::entry::provisioning_configuration_evaluator_main().await
        }
        "aos-image-rollout-boot" => aos_cli::entry::image_rollout_boot_main(),
        "aos-image-rollout-provider" => aos_cli::entry::image_rollout_provider_main(),
        "aos-image-rollout-observer" => aos_cli::entry::image_rollout_observer_main(),
        _ => aos_cli::entry::apm_main().await,
    }
}
