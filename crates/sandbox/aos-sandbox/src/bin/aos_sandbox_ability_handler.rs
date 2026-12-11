//! Process entry point for the native host sandbox ability handler.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_sandbox::ability_handler::SandboxAbilityProvider;

fn main() {
    run_stdio_provider(
        "aos-sandbox-ability-handler",
        ProviderLimits::CANONICAL,
        SandboxAbilityProvider::production(),
    );
}
