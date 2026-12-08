//! Process entry point for the boot preparation provider.

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_boot_runtime::preparation::BootPreparationHandler;

fn main() {
    let handler = BootPreparationHandler::production();
    run_stdio_provider(
        "aos-boot-preparation-provider",
        ProviderLimits::COMPACT,
        move |purpose: &str, input: &[u8]| handler.handle(purpose, input),
    );
}
