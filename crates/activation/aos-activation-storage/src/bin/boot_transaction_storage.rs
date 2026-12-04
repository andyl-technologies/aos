//! Process entry point for the boot transaction storage provider.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::boot_transaction_storage;

fn main() {
    run_stdio_provider(
        "aos-boot-transaction-storage-provider",
        ProviderLimits::COMPACT,
        boot_transaction_storage::handle,
    );
}
